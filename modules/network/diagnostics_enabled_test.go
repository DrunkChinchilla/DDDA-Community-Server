//go:build diagnostics

package network

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atvaark/dragons-dogma-server/modules/game"
)

type diagnosticCountingDB struct {
	game.Database
	reads  atomic.Int64
	writes atomic.Int64
	fail   bool
}

func (d *diagnosticCountingDB) GetPawnRewards(id uint64) (*game.PawnRewards, error) {
	d.reads.Add(1)
	return d.Database.GetPawnRewards(id)
}
func (d *diagnosticCountingDB) PutPawnRewards(r *game.PawnRewards) error {
	d.writes.Add(1)
	if d.fail {
		return errors.New("synthetic-access-token-refresh-secret")
	}
	return d.Database.PutPawnRewards(r)
}
func newTrace(t *testing.T, export bool) (*DiagnosticRecorder, string, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "trace.jsonl")
	cfg := DiagnosticConfig{File: path, Scenario: "synthetic"}
	exportDir := filepath.Join(dir, "raw")
	if export {
		cfg.ExportDir = exportDir
		cfg.ExportTargets = []uint64{0x1111}
	}
	r, err := NewDiagnosticRecorder(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return r, path, exportDir
}
func traceEvents(t *testing.T, path string) []diagnosticEvent {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var events []diagnosticEvent
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	for scanner.Scan() {
		var e diagnosticEvent
		if err := json.Unmarshal(scanner.Bytes(), &e); err != nil {
			t.Fatal(err)
		}
		events = append(events, e)
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	return events
}
func traceWrite(t *testing.T, c *ClientConn, a *UserArea) {
	t.Helper()
	wire, err := WriteUserArea(a)
	if err != nil {
		t.Fatal(err)
	}
	beginWrite(t, c, len(wire))
	sendChunk(t, c, 0, wire)
	mustSend(t, c, &TusUserAreaWriteRequestFooter{})
	mustReceive(t, c, &TusUserAreaWriteResponseFooter{})
}

func TestDiagnosticsReadWriteAcrossConnectionsAndExports(t *testing.T) {
	r, path, exportDir := newTrace(t, true)
	db := testDatabase(t)
	counted := &diagnosticCountingDB{Database: db}
	s, addr, roots := testServer(t, ServerConfig{Diagnostics: r}, counted)
	c := testClient(t, addr, roots)
	empty := readArea(t, c)
	c.Close()
	waitConnections(t, s, 0)
	a := *empty
	a.Unknown = 123
	a.Revision = 101
	a.Slots[0].IsFree = 0
	a.Slots[0].User = 0x2222
	a.Slots[0].ItemsCount = 11
	a.Slots[0].Items[0] = 0
	a.Slots[0].Items[9] = 7
	c = testClient(t, addr, roots)
	traceWrite(t, c, &a)
	c.Close()
	waitConnections(t, s, 0)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if counted.reads.Load() != 1 || counted.writes.Load() != 1 {
		t.Fatal("diagnostics added database calls or changed write policy")
	}
	stored, err := db.GetPawnRewards(0x1111)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := pawnRewardsToUserArea(stored)
	if err != nil || !reflect.DeepEqual(decoded, &a) {
		t.Fatal("diagnostics changed reward data")
	}
	events := traceEvents(t, path)
	ids := map[string]uint64{}
	readConn, writeConn := int64(0), int64(0)
	snapshots := map[string]string{}
	foundDiff := false
	for _, e := range events {
		if e.IdentityVerified {
			t.Fatal("unverified FastData presented as identity")
		}
		if e.Participant == "1111" || e.Target == "0000000000001111" {
			t.Fatal("raw identity in trace")
		}
		if e.Kind == "area_read_begin" {
			readConn = e.ConnectionID
		}
		if e.Kind == "area_write_begin" {
			writeConn = e.ConnectionID
		}
		if e.Kind == "commit_begin" || e.Kind == "commit_complete" || e.Kind == "write_response_send_begin" || e.Kind == "write_response_send_complete" {
			ids[e.Kind] = e.EventID
		}
		if e.ExportFile != "" {
			snapshots[e.ExportFile] = e.SnapshotSHA256
		}
		if e.Kind == "area_difference" {
			foundDiff = true
			if e.ComparisonBase != "last_observed_snapshot_not_atomic_head" || !e.OriginReadUnknown || e.BeforeSHA256 == "" || e.AfterSHA256 == "" || e.BeforeSHA256 == e.AfterSHA256 {
				t.Fatal("misleading baseline claim")
			}
			if len(e.ChangedSlots) != 1 || e.ChangedSlots[0].Index != 0 || e.ChangedSlots[0].AfterCount != 11 || len(e.ChangedSlots[0].Refs) != 2 {
				t.Fatal("physical diff incorrect")
			}
		}
	}
	if readConn == 0 || writeConn == 0 || readConn == writeConn || !foundDiff {
		t.Fatal("missing cross-connection trace")
	}
	if ids["commit_begin"] == 0 || !(ids["commit_begin"] < ids["commit_complete"] && ids["commit_complete"] < ids["write_response_send_begin"] && ids["write_response_send_begin"] < ids["write_response_send_complete"]) {
		t.Fatal("commit/response ordering lost")
	}
	if len(snapshots) != 2 {
		t.Fatalf("raw export count=%d", len(snapshots))
	}
	for name, hash := range snapshots {
		raw, err := os.ReadFile(filepath.Join(exportDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if len(raw) != 5308 {
			t.Fatal("not a physical 5308-byte export")
		}
		sum := sha256.Sum256(raw)
		if hex.EncodeToString(sum[:]) != hash {
			t.Fatal("raw export fingerprint mismatch")
		}
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(content, []byte("synthetic-auth-secret")) {
		t.Fatal("auth bytes in trace")
	}
	if stats := r.Stats(); stats.DroppedEvents != 0 || stats.Exported != 2 || stats.OutputFailed {
		t.Fatalf("trace incomplete: %+v", stats)
	}
}

func TestDiagnosticsRedactsOpaqueClaimsAndAuthPackets(t *testing.T) {
	r, path, dir := newTrace(t, true)
	d := (&Server{config: ServerConfig{Diagnostics: r}}).startConnectionDiagnostics(1)
	d.participant("synthetic-access-token\nrefresh-token\x00password")
	buffer := &logBuffer{}
	c := NewClientConn(buffer, 1, false)
	c.diag = d
	c.LocalSequenceID = 123
	packet := &AuthenticationInformationRequestData{DataChunkPacket{ChunkData: []byte("synthetic-auth-secret")}}
	if err := c.Send(packet); err != nil {
		t.Fatal(err)
	}
	plain := &logBuffer{}
	p := NewClientConn(plain, 1, false)
	p.LocalSequenceID = 123
	if err := p.Send(&AuthenticationInformationRequestData{DataChunkPacket{ChunkData: []byte("synthetic-auth-secret")}}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buffer.Bytes(), plain.Bytes()) {
		t.Fatal("diagnostic hook changed wire bytes")
	}
	d.packet("packet_sent", PacketHeader{}, "")
	d.closed("test_done")
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"synthetic-access-token", "refresh-token", "password", "synthetic-auth-secret"} {
		if bytes.Contains(data, []byte(secret)) {
			t.Fatal("secret recorded")
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatal("auth packet exported as snapshot")
	}
	zero := false
	for _, e := range traceEvents(t, path) {
		if e.PacketSequence != nil && *e.PacketSequence == 0 && e.PayloadLength != nil && *e.PayloadLength == 0 {
			zero = true
		}
	}
	if !zero {
		t.Fatal("zero sequence/length omitted")
	}
}

func TestDiagnosticsMalformedAndCommitFailureKeepData(t *testing.T) {
	for _, kind := range []string{"malformed", "commit_failure"} {
		t.Run(kind, func(t *testing.T) {
			r, path, _ := newTrace(t, false)
			db := testDatabase(t)
			counted := &diagnosticCountingDB{Database: db, fail: kind == "commit_failure"}
			s, addr, roots := testServer(t, ServerConfig{Diagnostics: r}, counted)
			c := testClient(t, addr, roots)
			if kind == "malformed" {
				mustSend(t, c, &TusUserAreaWriteRequestHeader{User: "1111", DataLength: 0})
			} else {
				wire, err := WriteUserArea(NewUserArea())
				if err != nil {
					t.Fatal(err)
				}
				beginWrite(t, c, len(wire))
				sendChunk(t, c, 0, wire)
				mustSend(t, c, &TusUserAreaWriteRequestFooter{})
			}
			expectClosed(t, c)
			c.Close()
			waitConnections(t, s, 0)
			s.Close()
			r.Close()
			if data, err := db.GetPawnRewards(0x1111); err != nil || data != nil {
				t.Fatal("failed request changed database")
			}
			found := false
			for _, e := range traceEvents(t, path) {
				if e.Kind == "commit_complete" {
					t.Fatal("failed commit recorded as success")
				}
				if e.Kind == "request_rejected" {
					found = true
					if kind == "malformed" && e.Reason != "write_size_invalid" || kind == "commit_failure" && e.Reason != "commit_failed" {
						t.Fatal("wrong rejection reason")
					}
				}
			}
			if !found {
				t.Fatal("missing rejection")
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(data), "synthetic-access-token-refresh-secret") {
				t.Fatal("error value leaked")
			}
		})
	}
}

func TestDiagnosticsOutputFailureDoesNotFailGameWrite(t *testing.T) {
	r, _, _ := newTrace(t, false)
	r.file.Close() // Simulate local diagnostic disk/output failure only.
	db := testDatabase(t)
	s, addr, roots := testServer(t, ServerConfig{Diagnostics: r}, db)
	c := testClient(t, addr, roots)
	a := NewUserArea()
	a.Revision = 123
	traceWrite(t, c, a)
	c.Close()
	waitConnections(t, s, 0)
	s.Close()
	if err := r.Close(); err == nil {
		t.Fatal("output failure not reported")
	}
	data, err := db.GetPawnRewards(0x1111)
	if err != nil || data == nil || data.Revision != 123 {
		t.Fatal("output failure changed game storage")
	}
}

func TestDiagnosticsQuotaConsentAndQueueBounds(t *testing.T) {
	dir := t.TempDir()
	cfg := DiagnosticConfig{File: filepath.Join(dir, "trace.jsonl"), ExportDir: filepath.Join(dir, "raw"), ExportTargets: []uint64{0x1111}, MaxExports: 1, MaxLogBytes: 4096}
	r, err := NewDiagnosticRecorder(cfg)
	if err != nil {
		t.Fatal(err)
	}
	d := (&Server{config: ServerConfig{Diagnostics: r}}).startConnectionDiagnostics(1)
	d.begin("read", 0x2222)
	d.snapshot("read_snapshot", NewUserArea(), false)
	d.begin("read", 0x1111)
	for i := 0; i < 4; i++ {
		d.snapshot("read_snapshot", NewUserArea(), false)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(cfg.ExportDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || r.Stats().ExportAttempts != 1 {
		t.Fatal("raw scope/quota not bounded")
	}
	info, err := os.Stat(cfg.File)
	if err != nil || info.Size() > 4096 {
		t.Fatal("log cap exceeded")
	}
	// Nonblocking producer with a deliberately stalled/not-started worker.
	q := &DiagnosticRecorder{queue: make(chan diagnosticItem, 1), start: time.Now()}
	for i := 0; i < 1000; i++ {
		q.emit(diagnosticEvent{Kind: "bounded_queue"}, nil, 0)
	}
	if len(q.queue) != 1 || q.Stats().DroppedEvents != 999 {
		t.Fatal("queue not bounded")
	}
	for i := 0; i < 200; i++ {
		r.note(uint64(i), *NewUserArea(), 1, 1)
	}
	if len(r.observed) != 128 {
		t.Fatal("snapshot observation cache unbounded")
	}
}

func TestDiagnosticsExplicitConfigurationAndExclusiveFiles(t *testing.T) {
	dir := t.TempDir()
	for _, cfg := range []DiagnosticConfig{{}, {File: filepath.Join(dir, "server.db")}, {File: filepath.Join(dir, "a.jsonl"), ExportDir: filepath.Join(dir, "raw")}, {File: filepath.Join(dir, "a.jsonl"), Scenario: "bad\nlabel"}} {
		if _, err := NewDiagnosticRecorder(cfg); err == nil {
			t.Fatal("unsafe diagnostic config accepted")
		}
	}
	path := filepath.Join(dir, "existing.jsonl")
	if err := os.WriteFile(path, []byte("protected"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewDiagnosticRecorder(DiagnosticConfig{File: path}); err == nil {
		t.Fatal("overwrote prior log")
	}
	b, err := os.ReadFile(path)
	if err != nil || string(b) != "protected" {
		t.Fatal("prior log modified")
	}
}

func TestDiagnosticsRecordsButDoesNotFixLegacyStaleOverwrite(t *testing.T) {
	r, path, _ := newTrace(t, false)
	db := testDatabase(t)
	counted := &diagnosticCountingDB{Database: db}
	s, addr, roots := testServer(t, ServerConfig{Diagnostics: r}, counted)
	c1, c2 := testClient(t, addr, roots), testClient(t, addr, roots)
	a, b := readArea(t, c1), readArea(t, c2)
	a.Slots[0].IsFree, a.Slots[0].User, a.Slots[0].ItemsCount, a.Slots[0].Items[0] = 0, 0x2222, 1, 7
	b.Slots[1].IsFree, b.Slots[1].User, b.Slots[1].ItemsCount, b.Slots[1].Items[0] = 0, 0x3333, 1, 8
	traceWrite(t, c1, a)
	traceWrite(t, c2, b)
	c1.Close()
	c2.Close()
	waitConnections(t, s, 0)
	s.Close()
	r.Close()
	if counted.reads.Load() != 2 || counted.writes.Load() != 2 {
		t.Fatal("diagnostics changed storage call count")
	}
	got, err := db.GetPawnRewards(0x1111)
	if err != nil {
		t.Fatal(err)
	}
	if got.Rewards[0] != nil || got.Rewards[1] == nil {
		t.Fatal("legacy A03 behavior changed")
	}
	found := false
	for _, event := range traceEvents(t, path) {
		for _, change := range event.ChangedSlots {
			if change.Index == 0 && change.BeforeFree == 0 && change.AfterFree == 1 {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("stale overwrite was not observable")
	}
	t.Log("A03 remains; diagnostic logging reports the physical removal but does not merge or reserve")
}

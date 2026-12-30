//go:build diagnostics

package network

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/atvaark/dragons-dogma-server/modules/rewardtest"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type DiagnosticConfig struct {
	Rotate        bool
	File          string
	Scenario      string
	ExportDir     string
	ExportTargets []uint64 // Explicit consent scope, never an authorization ACL.
	MaxLogBytes   int64
	MaxExports    int
}
type DiagnosticStats struct {
	DroppedEvents  uint64 `json:"dropped_events"`
	Exported       uint64 `json:"exported"`
	ExportAttempts uint64 `json:"export_attempts"`
	ExportFailures uint64 `json:"export_failures"`
	OutputFailed   bool   `json:"output_failed"`
}
type diagnosticSlot struct {
	Index      int    `json:"index"`
	IsFree     byte   `json:"is_free"`
	ItemsCount uint32 `json:"items_count"`
	Sender     string `json:"sender"`
}
type diagnosticRefChange struct {
	Index         int   `json:"index"`
	Before        int32 `json:"before"`
	After         int32 `json:"after"`
	BeforePresent bool  `json:"before_present"`
	AfterPresent  bool  `json:"after_present"`
}
type diagnosticSlotChange struct {
	Index           int                   `json:"index"`
	BeforeFree      byte                  `json:"before_free"`
	AfterFree       byte                  `json:"after_free"`
	BeforeCount     uint32                `json:"before_count"`
	AfterCount      uint32                `json:"after_count"`
	BeforeSender    string                `json:"before_sender"`
	AfterSender     string                `json:"after_sender"`
	Refs            []diagnosticRefChange `json:"refs"`
	ActivePositions []diagnosticRefChange `json:"active_positions,omitempty"`
}
type diagnosticEvent struct {
	Schema               int                    `json:"schema"`
	Session              string                 `json:"session"`
	EventID              uint64                 `json:"event_id"`
	TimeUTC              time.Time              `json:"time_utc"`
	ElapsedNS            int64                  `json:"elapsed_ns"`
	Scenario             string                 `json:"scenario"`
	Kind                 string                 `json:"kind"`
	ConnectionID         int64                  `json:"connection_id"`
	Participant          string                 `json:"participant"`
	IdentityVerified     bool                   `json:"identity_verified"`
	Target               string                 `json:"target,omitempty"`
	TargetState          string                 `json:"target_state,omitempty"`
	Operation            string                 `json:"operation,omitempty"`
	OperationIndex       uint64                 `json:"operation_index,omitempty"`
	Packet               string                 `json:"packet,omitempty"`
	PacketSequence       *uint16                `json:"packet_sequence,omitempty"`
	PayloadLength        *uint16                `json:"payload_length,omitempty"`
	Reason               string                 `json:"reason,omitempty"`
	TrialRequest         string                 `json:"trial_request,omitempty"`
	TrialPhase           string                 `json:"trial_phase,omitempty"`
	TrialApproval        string                 `json:"trial_approval,omitempty"`
	SnapshotRole         string                 `json:"snapshot_role,omitempty"`
	SnapshotSHA256       string                 `json:"snapshot_sha256,omitempty"`
	BeforeSHA256         string                 `json:"before_sha256,omitempty"`
	AfterSHA256          string                 `json:"after_sha256,omitempty"`
	ObservationID        uint64                 `json:"observation_id,omitempty"`
	ComparisonBase       string                 `json:"comparison_base,omitempty"`
	ComparisonConnection int64                  `json:"comparison_connection,omitempty"`
	ComparisonOperation  uint64                 `json:"comparison_operation,omitempty"`
	OriginReadUnknown    bool                   `json:"origin_read_unknown"`
	RecordMissing        bool                   `json:"record_missing,omitempty"`
	Unknown              *uint32                `json:"unknown,omitempty"`
	Revision             *uint32                `json:"revision,omitempty"`
	BeforeUnknown        *uint32                `json:"before_unknown,omitempty"`
	BeforeRevision       *uint32                `json:"before_revision,omitempty"`
	Slots                []diagnosticSlot       `json:"slots,omitempty"`
	ChangedSlots         []diagnosticSlotChange `json:"changed_slots,omitempty"`
	ExportFile           string                 `json:"export_file,omitempty"`
	ExportStatus         string                 `json:"export_status,omitempty"`
	Stats                *DiagnosticStats       `json:"stats,omitempty"`
}
type diagnosticItem struct {
	event  diagnosticEvent
	raw    []byte
	export bool
}
type diagnosticObservation struct {
	area       UserArea
	connection int64
	operation  uint64
	id         uint64
}
type DiagnosticRecorder struct {
	config         DiagnosticConfig
	file           *os.File
	secret         [32]byte
	session        string
	start          time.Time
	targets        map[uint64]bool
	mu             sync.Mutex
	closed         bool
	next           uint64
	queue          chan diagnosticItem
	done           chan struct{}
	cacheMu        sync.Mutex
	observed       map[uint64]diagnosticObservation
	observationID  uint64
	dropped        atomic.Uint64
	exported       atomic.Uint64
	exportAttempts atomic.Uint64
	exportFailures atomic.Uint64
	failed         atomic.Bool
}

func NewDiagnosticRecorder(cfg DiagnosticConfig) (*DiagnosticRecorder, error) {
	if cfg.File == "" || !strings.HasSuffix(strings.ToLower(cfg.File), ".jsonl") {
		return nil, errors.New("diagnostics requires a new .jsonl file")
	}
	if cfg.Scenario == "" {
		cfg.Scenario = "local"
	}
	if len(cfg.Scenario) > 64 {
		return nil, errors.New("diagnostic scenario label too long")
	}
	for _, c := range cfg.Scenario {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return nil, errors.New("diagnostic label must contain only letters, digits, dash and underscore")
		}
	}
	if cfg.MaxLogBytes == 0 {
		cfg.MaxLogBytes = 16 << 20
	}
	if cfg.MaxExports == 0 {
		cfg.MaxExports = 64
	}
	if cfg.MaxLogBytes < 4096 || cfg.MaxLogBytes > 1<<30 || cfg.MaxExports < 1 || cfg.MaxExports > 1024 {
		return nil, errors.New("invalid diagnostic output limits")
	}
	if cfg.ExportDir != "" && len(cfg.ExportTargets) == 0 {
		return nil, errors.New("raw export requires an explicit target consent list")
	}
	if cfg.ExportDir == "" && len(cfg.ExportTargets) > 0 {
		return nil, errors.New("export target list requires an export directory")
	}
	r := &DiagnosticRecorder{config: cfg, start: time.Now(), targets: map[uint64]bool{}, queue: make(chan diagnosticItem, 256), done: make(chan struct{}), observed: map[uint64]diagnosticObservation{}}
	if _, err := rand.Read(r.secret[:]); err != nil {
		return nil, err
	}
	if cfg.Rotate {
		if _, err := os.Lstat(cfg.File + ".previous"); !os.IsNotExist(err) {
			return nil, errors.New("new diagnostic rotation path required")
		}
	}
	var id [12]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	r.session = hex.EncodeToString(id[:])
	for _, target := range cfg.ExportTargets {
		r.targets[target] = true
	}
	if cfg.ExportDir != "" {
		if err := os.MkdirAll(cfg.ExportDir, 0700); err != nil {
			return nil, err
		}
	}
	f, err := os.OpenFile(cfg.File, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	r.file = f
	go r.run()
	r.emit(diagnosticEvent{Kind: "session_start"}, nil, 0)
	return r, nil
}
func (r *DiagnosticRecorder) Stats() DiagnosticStats {
	return DiagnosticStats{DroppedEvents: r.dropped.Load(), Exported: r.exported.Load(), ExportAttempts: r.exportAttempts.Load(), ExportFailures: r.exportFailures.Load(), OutputFailed: r.failed.Load()}
}
func (r *DiagnosticRecorder) Close() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	if !r.closed {
		r.closed = true
		close(r.queue)
	}
	r.mu.Unlock()
	<-r.done
	if r.failed.Load() {
		return errors.New("diagnostic output failed; game storage was not affected")
	}
	return nil
}
func (r *DiagnosticRecorder) pseudonym(domain string, data []byte) string {
	h := hmac.New(sha256.New, r.secret[:])
	h.Write([]byte(domain))
	h.Write([]byte{0})
	h.Write(data)
	return hex.EncodeToString(h.Sum(nil)[:12])
}
func (r *DiagnosticRecorder) identity(id uint64) string {
	var raw [8]byte
	binary.BigEndian.PutUint64(raw[:], id)
	return r.pseudonym("identity", raw[:])
}
func (r *DiagnosticRecorder) emit(e diagnosticEvent, raw []byte, target uint64) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	r.next++
	e.EventID = r.next
	e.Schema = 1
	e.Session = r.session
	e.Scenario = r.config.Scenario
	e.TimeUTC = time.Now().UTC()
	e.ElapsedNS = time.Since(r.start).Nanoseconds()
	item := diagnosticItem{event: e}
	if len(raw) == userAreaLen && r.config.ExportDir != "" && r.targets[target] {
		item.raw = raw
		item.export = true
	}
	select {
	case r.queue <- item:
	default:
		r.dropped.Add(1)
	}
}
func (r *DiagnosticRecorder) run() {
	defer close(r.done)
	var written int64
	writeEvent := func(e diagnosticEvent) {
		b, err := json.Marshal(e)
		if err != nil {
			r.failed.Store(true)
			return
		}
		b = append(b, '\n')
		if written+int64(len(b)) > r.config.MaxLogBytes && r.config.Rotate && !r.failed.Load() {
			if r.file.Sync() != nil || r.file.Close() != nil || os.Rename(r.config.File, r.config.File+".previous") != nil {
				r.failed.Store(true)
			} else {
				f, e := os.OpenFile(r.config.File, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
				if e != nil {
					r.failed.Store(true)
				} else {
					r.file = f
					written = 0
				}
			}
		}
		if written+int64(len(b)) > r.config.MaxLogBytes {
			r.dropped.Add(1)
			return
		}
		n, err := r.file.Write(b)
		written += int64(n)
		if err != nil || n != len(b) {
			r.failed.Store(true)
		}
	}
	for item := range r.queue {
		if item.export {
			if r.exportAttempts.Load() >= uint64(r.config.MaxExports) {
				item.event.ExportStatus = "quota_reached"
			} else {
				r.exportAttempts.Add(1)
				name := fmt.Sprintf("%s-c%d-o%d-e%d-%s.bin", r.session, item.event.ConnectionID, item.event.OperationIndex, item.event.EventID, item.event.SnapshotRole)
				f, err := os.OpenFile(filepath.Join(r.config.ExportDir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
				if err == nil {
					var n int
					n, err = f.Write(item.raw)
					closeErr := f.Close()
					if err == nil && n != len(item.raw) {
						err = io.ErrShortWrite
					}
					if err == nil {
						err = closeErr
					}
				}
				if err != nil {
					r.exportFailures.Add(1)
					item.event.ExportStatus = "failed"
				} else {
					r.exported.Add(1)
					item.event.ExportStatus = "written"
					item.event.ExportFile = name
				}
			}
		}
		writeEvent(item.event)
	}
	r.mu.Lock()
	r.next++
	id := r.next
	r.mu.Unlock()
	stats := r.Stats()
	writeEvent(diagnosticEvent{Schema: 1, Session: r.session, Scenario: r.config.Scenario, EventID: id, TimeUTC: time.Now().UTC(), ElapsedNS: time.Since(r.start).Nanoseconds(), Kind: "session_end", Stats: &stats})
	if err := r.file.Sync(); err != nil {
		r.failed.Store(true)
	}
	if err := r.file.Close(); err != nil {
		r.failed.Store(true)
	}
}
func (r *DiagnosticRecorder) note(target uint64, area UserArea, connection int64, operation uint64) diagnosticObservation {
	r.cacheMu.Lock()
	defer r.cacheMu.Unlock()
	r.observationID++
	if _, ok := r.observed[target]; !ok && len(r.observed) >= 128 {
		var oldestTarget uint64
		oldest := ^uint64(0)
		for key, entry := range r.observed {
			if entry.id < oldest {
				oldest, oldestTarget = entry.id, key
			}
		}
		delete(r.observed, oldestTarget)
	}
	o := diagnosticObservation{area, connection, operation, r.observationID}
	r.observed[target] = o
	return o
}
func (r *DiagnosticRecorder) previous(target uint64) (diagnosticObservation, bool) {
	r.cacheMu.Lock()
	defer r.cacheMu.Unlock()
	o, ok := r.observed[target]
	return o, ok
}

type diagnosticConnection struct {
	recorder       *DiagnosticRecorder
	id             int64
	actor          string
	target         uint64
	op             string
	index          uint64
	active         bool
	reason         string
	beforeHash     string
	afterHash      string
	candidate      *UserArea
	commitDone     bool
	responseSent   bool
	trialPhase     string
	trialApproval  string
	trialRecipient uint64
	trialKind      string
	targetState    string
}

func (s *Server) startConnectionDiagnostics(id int64) *diagnosticConnection {
	if s.config.Diagnostics == nil {
		return nil
	}
	d := &diagnosticConnection{recorder: s.config.Diagnostics, id: id, actor: "unknown"}
	if s.config.Trial != nil {
		d.trialPhase = s.config.Trial.Plan.Phase
		d.trialApproval = s.config.Trial.Plan.ApprovalMode()
		_, d.trialRecipient, _ = s.config.Trial.Plan.IDs()
	}
	d.event("connection_open", "")
	return d
}
func (d *diagnosticConnection) base(kind, reason string) diagnosticEvent {
	e := diagnosticEvent{Kind: kind, ConnectionID: d.id, Participant: d.actor, Reason: reason, Operation: d.op, OperationIndex: d.index, BeforeSHA256: d.beforeHash, AfterSHA256: d.afterHash, OriginReadUnknown: true}
	e.TrialPhase = d.trialPhase
	e.TrialApproval = d.trialApproval
	e.TargetState = d.targetState
	if d.op != "" {
		e.Target = d.recorder.identity(d.target)
	}
	return e
}
func (d *diagnosticConnection) event(kind, reason string) {
	if d != nil {
		if kind == "write_response_send_complete" {
			d.responseSent = true
		}
		d.recorder.emit(d.base(kind, reason), nil, 0)
	}
}
func (d *diagnosticConnection) participant(user string) {
	if d == nil {
		return
	}
	if id, err := strconv.ParseUint(user, 16, 64); err == nil {
		d.actor = d.recorder.identity(id)
	} else {
		d.actor = d.recorder.pseudonym("opaque_claim", []byte(user))
	}
	d.event("participant_claim_observed", "")
}
func (d *diagnosticConnection) authorization(op string, target uint64, state string) {
	if d == nil {
		return
	}
	d.op, d.target, d.targetState = op, target, state
	d.beforeHash, d.afterHash = "", ""
	d.event("request_authorization", "")
}
func (d *diagnosticConnection) begin(op string, target uint64) {
	if d == nil {
		return
	}
	d.op, d.target, d.active = op, target, true
	d.index++
	d.beforeHash, d.afterHash, d.candidate = "", "", nil
	d.commitDone, d.responseSent = false, false
	d.event("area_"+op+"_begin", "")
	if op == "read" && d.trialPhase == "consume" && target == d.trialRecipient {
		d.event("recipient_area_read_observation", "not_file_download_or_delivery")
	}
}
func (d *diagnosticConnection) packet(kind string, h PacketHeader, reason string) {
	if d == nil {
		return
	}
	e := d.base(kind, reason)
	e.Packet = h.String()
	seq, length := h.SequenceID, h.Length
	e.PacketSequence = &seq
	e.PayloadLength = &length
	d.recorder.emit(e, nil, 0)
}
func (d *diagnosticConnection) reject(reason string, err error) error {
	if d != nil {
		d.reason = reason
		d.event("request_rejected", reason)
	}
	return err
}
func (d *diagnosticConnection) closed(reason string) {
	if d == nil {
		return
	}
	if d.commitDone && !d.responseSent {
		d.event("commit_without_successful_response", "not_client_receipt_evidence")
	}
	if d.reason != "" {
		reason = d.reason
	}
	if d.active {
		d.event("area_"+d.op+"_failed", reason)
	}
	d.event("connection_closed", reason)
}
func (d *diagnosticConnection) complete(kind string) {
	if d == nil {
		return
	}
	d.event(kind, "")
	d.active = false
	d.op = ""
	d.targetState = ""
	d.beforeHash, d.afterHash, d.candidate = "", "", nil
}
func (d *diagnosticConnection) snapshot(role string, area *UserArea, missing bool) {
	if d == nil || area == nil {
		return
	}
	raw, err := serializeUserArea(area)
	if err != nil {
		return
	}
	sum := sha256.Sum256(raw)
	e := d.base("area_snapshot", "")
	e.SnapshotRole = role
	e.SnapshotSHA256 = hex.EncodeToString(sum[:])
	u, v := area.Unknown, area.Revision
	e.Unknown, e.Revision = &u, &v
	e.RecordMissing = missing
	for i, slot := range area.Slots {
		e.Slots = append(e.Slots, diagnosticSlot{i, slot.IsFree, slot.ItemsCount, d.recorder.identity(slot.User)})
	}
	if role == "read_snapshot" {
		if previous, ok := d.recorder.previous(d.target); ok && previous.area == *area {
			d.event("repeated_snapshot_observed", "not_operation_identity")
		}
		o := d.recorder.note(d.target, *area, d.id, d.index)
		e.ObservationID = o.id
	}
	d.recorder.emit(e, raw, d.target)
}
func (s *Server) observeWriteDiagnostics(client *ClientConn, target uint64, candidate *UserArea) {
	d := client.diag
	if d == nil {
		return
	}
	copyArea := *candidate
	d.candidate = &copyArea
	after, _ := serializeUserArea(candidate)
	sum := sha256.Sum256(after)
	d.afterHash = hex.EncodeToString(sum[:])
	d.snapshot("write_candidate", candidate, false)
	before, ok := d.recorder.previous(target)
	if !ok {
		d.event("comparison_unavailable", "no_observed_snapshot")
		return
	}
	raw, _ := serializeUserArea(&before.area)
	sum = sha256.Sum256(raw)
	d.beforeHash = hex.EncodeToString(sum[:])
	e := d.base("area_difference", "")
	e.ComparisonBase = "last_observed_snapshot_not_atomic_head"
	e.ObservationID = before.id
	e.ComparisonConnection = before.connection
	e.ComparisonOperation = before.operation
	u, v := before.area.Unknown, before.area.Revision
	e.BeforeUnknown, e.BeforeRevision = &u, &v
	u2, v2 := candidate.Unknown, candidate.Revision
	e.Unknown, e.Revision = &u2, &v2
	for i, next := range candidate.Slots {
		old := before.area.Slots[i]
		if old == next {
			continue
		}
		change := diagnosticSlotChange{Index: i, BeforeFree: old.IsFree, AfterFree: next.IsFree, BeforeCount: old.ItemsCount, AfterCount: next.ItemsCount, BeforeSender: d.recorder.identity(old.User), AfterSender: d.recorder.identity(next.User)}
		for j, ref := range next.Items {
			oldPresent := old.IsFree != 1 && uint32(j) < old.ItemsCount
			newPresent := next.IsFree != 1 && uint32(j) < next.ItemsCount
			if old.Items[j] != ref || oldPresent != newPresent {
				refChange := diagnosticRefChange{Index: j, Before: int32(old.Items[j]), After: int32(ref), BeforePresent: oldPresent, AfterPresent: newPresent}
				if old.Items[j] != ref {
					change.Refs = append(change.Refs, refChange)
				}
				if oldPresent != newPresent {
					change.ActivePositions = append(change.ActivePositions, refChange)
				}
				if !oldPresent && newPresent {
					d.event("reference_position_activated", "not_reward_delivery")
				}
				if oldPresent && !newPresent {
					d.event("reference_position_deactivated", "consume_or_unexpected_removal_not_delivery")
				}
				if !oldPresent && !newPresent {
					d.event("unused_reference_bytes_changed", "not_an_extra_reward")
				}
			}
		}
		e.ChangedSlots = append(e.ChangedSlots, change)
	}
	d.recorder.emit(e, nil, 0)
}
func (d *diagnosticConnection) committed() {
	if d == nil {
		return
	}
	d.commitDone = true
	if d.candidate != nil {
		d.recorder.note(d.target, *d.candidate, d.id, d.index)
	}
	d.event("commit_complete", "")
	if d.trialPhase == "consume" && d.trialKind == "test_reference_removed_not_delivery_proof" {
		d.event("recipient_userarea_change_committed", "not_delivery_proof")
	}
}

func (d *diagnosticConnection) trialEvent(kind string, r rewardtest.Request) {
	if d == nil {
		return
	}
	if kind == "trial_candidate_captured" {
		d.trialKind = r.Kind
	}
	event := d.base(kind, r.Kind)
	event.TrialRequest = r.ID
	event.TrialPhase = r.Plan.Phase
	event.TrialApproval = r.Plan.ApprovalMode()
	event.BeforeSHA256 = rewardtest.Hash(r.BeforePhysical)
	event.AfterSHA256 = rewardtest.Hash(r.CandidatePhysical)
	event.ComparisonBase = "review_checkpoint_not_client_origin"
	d.recorder.emit(event, nil, 0)
	if kind == "trial_candidate_captured" && (r.Plan.Phase != "consume" || !r.Reviewable) {
		var before, after UserArea
		if binary.Read(bytes.NewReader(r.BeforePhysical), binary.BigEndian, &before) == nil && binary.Read(bytes.NewReader(r.CandidatePhysical), binary.BigEndian, &after) == nil {
			for i, old := range before.Slots {
				next := after.Slots[i]
				for j, ref := range old.Items {
					if old.IsFree != 1 && uint32(j) < old.ItemsCount && (next.IsFree == 1 || uint32(j) >= next.ItemsCount || old.User != next.User || ref != next.Items[j]) {
						warning := event
						warning.Kind = "unexpected_reference_removal_candidate"
						warning.Reason = "not_committed_or_delivery_proof"
						d.recorder.emit(warning, nil, 0)
						return
					}
				}
			}
		}
	}
}
func diagnosticReason(err error) string {
	if errors.Is(err, io.EOF) {
		return "eof"
	}
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return "truncated_input"
	}
	var n net.Error
	if errors.As(err, &n) && n.Timeout() {
		return "timeout"
	}
	return "request_failed"
}

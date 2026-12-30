package network

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/atvaark/dragons-dogma-server/modules/rewardtest"
	"golang.org/x/sys/windows"
)

// Create the file already locked so the first poll cannot race ahead of the test.
func TestManualDecisionWindowsSharing(t *testing.T) {
	for _, kind := range []string{"released", "timeout", "wrong_digest", "malformed"} {
		t.Run(kind, func(t *testing.T) {
			seconds := 3
			if kind == "timeout" {
				seconds = 1
			}
			d, _, _, dir, cfg := trialNetwork(t, seconds)
			_, addr, roots := testServer(t, cfg, d)
			c := authClaimClient(t, addr, roots, "1111", true)
			c.readTimeout = 4 * time.Second
			sendTrial(t, c)
			req := pendingTrial(t, dir)
			decision := rewardtest.Decision{Schema: 1, RequestID: req.ID, Digest: req.Digest, Approve: true, DisposableAssets: true, OriginUnknownAccepted: true}
			if kind == "wrong_digest" {
				decision.Digest = "wrong"
			}
			data, err := json.Marshal(decision)
			if err != nil {
				t.Fatal(err)
			}
			if kind == "malformed" {
				data = []byte("{")
			}
			path := filepath.Join(dir, req.ID+".decision.json")
			p, err := windows.UTF16PtrFromString(path)
			if err != nil {
				t.Fatal(err)
			}
			h, err := windows.CreateFile(p, windows.GENERIC_WRITE, 0, nil, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
			if err != nil {
				t.Fatal(err)
			}
			f := os.NewFile(uintptr(h), path)
			defer f.Close()
			if _, err = f.Write(data); err != nil {
				t.Fatal(err)
			}
			if err = rewardtest.ReadJSON(path, &rewardtest.Decision{}); !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
				t.Fatalf("expected sharing violation, got %v", err)
			}
			time.Sleep(125 * time.Millisecond)
			if s := autoOverview(t, d); s.Stopped != "" || s.Pending != req.ID || s.Accepted != 0 {
				t.Fatalf("locked decision stopped or committed early: %q", s.Stopped)
			}
			if kind != "timeout" {
				if err = f.Close(); err != nil {
					t.Fatal(err)
				}
			}
			if kind == "released" {
				mustReceive(t, c, &TusUserAreaWriteResponseFooter{})
				snap, e := d.GetRewardSnapshot(0x2222)
				if e != nil || snap.Generation != 1 {
					t.Fatal("expected exactly one commit", e)
				}
				return
			}
			expectClosed(t, c)
			want := "review_refused_or_mismatched"
			if kind == "timeout" {
				want = "review_timeout"
			}
			if s := autoOverview(t, d); s.Stopped != want || s.Accepted != 0 {
				t.Fatalf("unexpected stop=%q accepted=%d", s.Stopped, s.Accepted)
			}
			if r, e := d.GetPawnRewards(0x2222); e != nil || r != nil {
				t.Fatal("unauthorized write", e)
			}
		})
	}
}

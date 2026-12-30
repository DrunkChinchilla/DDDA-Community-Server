//go:build diagnostics

package network

import (
	"encoding/json"
	"github.com/atvaark/dragons-dogma-server/modules/rewardtest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReceiptDiagnosticsRefZeroActivationAndCommitWithoutResponse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipt.jsonl")
	r, err := NewDiagnosticRecorder(DiagnosticConfig{File: path})
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{config: ServerConfig{Diagnostics: r}}
	d := s.startConnectionDiagnostics(1)
	before := NewUserArea()
	before.Slots[0].IsFree = 0
	before.Slots[0].Items[0] = 0
	before.Slots[0].User = 7
	d.begin("read", 1)
	d.snapshot("read_snapshot", before, false)
	d.snapshot("read_snapshot", before, false)
	d.complete("area_read_complete")
	after := *before
	after.Slots[0].ItemsCount = 1
	d.begin("write", 1)
	s.observeWriteDiagnostics(&ClientConn{diag: d}, 1, &after)
	d.committed()
	d.closed("synthetic_response_failure")
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	bytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(bytes)), "\n") {
		var event diagnosticEvent
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatal(err)
		}
		seen[event.Kind] = true
		if event.Kind == "area_difference" {
			changes := event.ChangedSlots
			if len(changes) != 1 || len(changes[0].Refs) != 0 || len(changes[0].ActivePositions) != 1 || !changes[0].ActivePositions[0].AfterPresent || changes[0].ActivePositions[0].After != 0 {
				t.Fatal("zero/unused position misclassified")
			}
		}
	}
	for _, kind := range []string{"reference_position_activated", "repeated_snapshot_observed", "commit_without_successful_response"} {
		if !seen[kind] {
			t.Fatal("missing receipt-analysis event", kind)
		}
	}
}

func TestReceiptDiagnosticsMarksUnexpectedRemovalAgainstReviewCheckpoint(t *testing.T) {
	path := filepath.Join(t.TempDir(), "removal.jsonl")
	r, err := NewDiagnosticRecorder(DiagnosticConfig{File: path})
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{config: ServerConfig{Diagnostics: r}}
	d := s.startConnectionDiagnostics(1)
	before := NewUserArea()
	before.Slots[0].IsFree = 0
	before.Slots[0].User = 7
	before.Slots[0].ItemsCount = 1
	before.Slots[0].Items[0] = 0
	after := *before
	after.Slots[0].ItemsCount = 0
	b, _ := serializeUserArea(before)
	a, _ := serializeUserArea(&after)
	d.trialEvent("trial_candidate_captured", rewardtest.Request{ID: "synthetic", Plan: rewardtest.Plan{Phase: "send"}, BeforePhysical: b, CandidatePhysical: a})
	d.trialPhase, d.trialRecipient = "consume", 2
	d.begin("read", 1)
	d.complete("area_read_complete")
	d.begin("read", 2)
	d.complete("area_read_complete")
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "unexpected_reference_removal_candidate") || !strings.Contains(string(raw), "review_checkpoint_not_client_origin") {
		t.Fatal("missing removal classification")
	}
	if strings.Count(string(raw), "recipient_area_read_observation") != 1 {
		t.Fatal("sender read mislabeled as recipient read")
	}
}

func TestAutomaticDiagnosticsLabelsPolicyWithoutProvenance(t *testing.T) {
	path := filepath.Join(t.TempDir(), "automatic.jsonl")
	r, err := NewDiagnosticRecorder(DiagnosticConfig{File: path})
	if err != nil {
		t.Fatal(err)
	}
	p := rewardtest.Plan{Approval: rewardtest.Automatic, Phase: "send", Sender: "0200000000000001", Recipient: "0200000000000002"}
	s := &Server{config: ServerConfig{Diagnostics: r, Trial: &rewardtest.Controller{Plan: p}}}
	d := s.startConnectionDiagnostics(1)
	d.begin("write", automaticB)
	d.trialEvent("trial_automatic_policy_approved", rewardtest.Request{ID: "synthetic", Plan: p, Kind: "single_test_reference_added", Reviewable: true})
	d.closed("synthetic")
	if err = r.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var event diagnosticEvent
		if json.Unmarshal([]byte(line), &event) != nil {
			t.Fatal("bad diagnostic")
		}
		if event.Kind == "trial_automatic_policy_approved" {
			found = true
			if event.TrialApproval != rewardtest.Automatic || event.IdentityVerified || !event.OriginReadUnknown || event.ComparisonBase != "review_checkpoint_not_client_origin" {
				t.Fatal(event)
			}
		}
	}
	if !found {
		t.Fatal("missing automatic policy event")
	}
}

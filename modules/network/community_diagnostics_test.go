//go:build diagnostics

package network

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestCommunityTraceRotation(t *testing.T) {
	p := filepath.Join(t.TempDir(), "trace.jsonl")
	r, e := NewDiagnosticRecorder(DiagnosticConfig{File: p, Scenario: "phase5b", Rotate: true, MaxLogBytes: 4096})
	if e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 48; i++ {
		r.emit(diagnosticEvent{Kind: "native_write_header", Reason: "other_area"}, nil, 0)
	}
	if e := r.Close(); e != nil {
		t.Fatal(e)
	}
	if r.Stats().DroppedEvents != 0 {
		t.Fatal("dropped trace")
	}
	for _, path := range []string{p, p + ".previous"} {
		b, e := os.ReadFile(path)
		if e != nil || len(b) > 4096 || len(b) == 0 || path == p && !bytes.Contains(b, []byte("session_end")) {
			t.Fatal(path, e)
		}
	}
}

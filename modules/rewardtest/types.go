// Package rewardtest implements one small, explicitly authorized disposable trial.
// It does not infer a client baseline, verify GOG ownership or merge snapshots.
package rewardtest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/atvaark/dragons-dogma-server/modules/game"
)

var ErrStopped = errors.New("experimental window stopped or exhausted")
var ErrReview = errors.New("exact operator review missing or invalid")

type Plan struct {
	Schema        int       `json:"schema"`
	RunID         string    `json:"run_id"`
	WindowID      string    `json:"window_id"`
	Phase         string    `json:"phase"`
	Sender        string    `json:"sender_hex"`
	Recipient     string    `json:"recipient_hex"`
	Opens         time.Time `json:"opens_utc"`
	Expires       time.Time `json:"expires_utc"`
	ReviewSeconds int       `json:"review_seconds"`
	MaxWrites     int       `json:"max_writes"`
	Approval      string    `json:"approval,omitempty"`
}

const Manual = "manual"
const Automatic = "automatic"

func (p Plan) ApprovalMode() string {
	if p.Approval == "" {
		return Manual
	}
	return p.Approval
}
func (p Plan) CandidateLifetime() time.Duration {
	if p.ApprovalMode() == Automatic {
		return 30 * time.Second
	}
	return time.Duration(p.ReviewSeconds) * time.Second
}

func Label(s string) bool {
	if len(s) < 1 || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}
func (p Plan) IDs() (uint64, uint64, error) {
	a, e := strconv.ParseUint(p.Sender, 16, 64)
	if e != nil {
		return 0, 0, e
	}
	b, e := strconv.ParseUint(p.Recipient, 16, 64)
	if e != nil || a == 0 || b == 0 || a == b {
		return 0, 0, errors.New("two distinct trial IDs required")
	}
	return a, b, nil
}
func (p Plan) Validate() error {
	mode := p.ApprovalMode()
	if (mode != Manual && mode != Automatic) || (mode == Manual && (p.ReviewSeconds < 1 || p.ReviewSeconds > 60)) || (mode == Automatic && p.ReviewSeconds != 0) || p.Schema != 1 || !Label(p.RunID) || !Label(p.WindowID) || (p.Phase != "send" && p.Phase != "consume") || p.MaxWrites < 1 || p.MaxWrites > 4 || p.Opens.IsZero() || !p.Expires.After(p.Opens) || p.Expires.Sub(p.Opens) > 5*time.Minute {
		return errors.New("invalid bounded experimental plan")
	}
	_, _, err := p.IDs()
	return err
}
func (p Plan) Actor() uint64 {
	a, b, _ := p.IDs()
	if p.Phase == "consume" {
		return b
	}
	return a
}
func (p Plan) Active(now time.Time) bool { return !now.Before(p.Opens) && now.Before(p.Expires) }
func Hash(raw []byte) string             { h := sha256.Sum256(raw); return hex.EncodeToString(h[:]) }

type Request struct {
	Schema            int       `json:"schema"`
	ID                string    `json:"request_id"`
	Plan              Plan      `json:"plan"`
	Actor             uint64    `json:"actor"`
	Target            uint64    `json:"target"`
	Generation        uint64    `json:"checkpoint_generation"`
	BeforeRecordHash  string    `json:"before_record_sha256"`
	BeforePhysical    []byte    `json:"before_physical"`
	CandidatePhysical []byte    `json:"candidate_physical"`
	BeforeJSON        []byte    `json:"before_json,omitempty"`
	CandidateJSON     []byte    `json:"candidate_json"`
	Kind              string    `json:"kind"`
	Reviewable        bool      `json:"reviewable"`
	Captured          time.Time `json:"captured_utc"`
	Deadline          time.Time `json:"deadline_utc"`
	Digest            string    `json:"review_digest"`
}

func (r Request) CalculateDigest() string { r.Digest = ""; b, _ := json.Marshal(r); return Hash(b) }

type Decision struct {
	Schema                int    `json:"schema"`
	RequestID             string `json:"request_id"`
	Digest                string `json:"review_digest"`
	Approve               bool   `json:"approve"`
	DisposableAssets      bool   `json:"disposable_assets"`
	OriginUnknownAccepted bool   `json:"origin_unknown_accepted"`
	Method                string `json:"approval_method,omitempty"`
}

func (d Decision) ApprovalMode() string {
	if d.Method == "" {
		return Manual
	}
	return d.Method
}

type Commit struct {
	Sequence    uint64
	OperationID string
	Generation  uint64
	RequestID   string
}
type Store interface {
	OpenTrial(Plan) error
	CheckTrial(Plan) error
	CaptureTrial(Plan, uint64, uint64, *game.PawnRewards) (Request, error)
	CommitTrial(Request, Decision) (Commit, error)
	StopTrial(Plan, string) error
	RecordTrialResponse(string, bool) error
}

type Writer interface {
	Write(context.Context, uint64, uint64, *game.PawnRewards) (Commit, error)
}

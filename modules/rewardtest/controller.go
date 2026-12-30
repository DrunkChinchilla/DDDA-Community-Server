package rewardtest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/atvaark/dragons-dogma-server/modules/access"
	"github.com/atvaark/dragons-dogma-server/modules/game"
)

// ReadEmptyArea authorizes only an in-memory response. ReadArea remains pair-only.
const ReadEmptyArea access.Operation = "read_empty_area"

type Controller struct {
	Plan      Plan
	Directory *access.Directory
	Store     Store
	ReviewDir string
	stopped   atomic.Bool
}

func NewController(p Plan, d *access.Directory, s Store, path string) (*Controller, error) {
	if p.Validate() != nil || d == nil || s == nil || (path == "" && p.ApprovalMode() == Manual) {
		return nil, errors.New("experimental configuration incomplete")
	}
	a, b, _ := p.IDs()
	if !d.AllowsTarget(a) || !d.AllowsTarget(b) {
		return nil, errors.New("trial IDs must be enrolled and active")
	}
	if p.ApprovalMode() == Automatic && (!d.ProfileBound(a) || !d.ProfileBound(b)) {
		return nil, errors.New("automatic trial requires explicit profile/wire bindings for both participants")
	}
	// Each process gets a new directory. No stale decision is loaded at startup.
	if path != "" {
		if err := os.Mkdir(path, 0700); err != nil {
			return nil, errors.New("new private review directory required")
		}
	}
	if err := s.OpenTrial(p); err != nil {
		return nil, err
	}
	return &Controller{Plan: p, Directory: d, Store: s, ReviewDir: path}, nil
}
func (c *Controller) Stop(reason string) error {
	c.stopped.Store(true)
	return c.Store.StopTrial(c.Plan, reason)
}
func (c *Controller) Authorize(ctx context.Context, who access.Participant, op access.Operation, target uint64) error {
	if c.stopped.Load() {
		return ErrStopped
	}
	if err := c.Store.CheckTrial(c.Plan); err != nil {
		_ = c.Stop("admission_after_stop_or_pending")
		return err
	}
	if err := c.Directory.Validate(ctx, who); err != nil {
		return err
	}
	a, b, _ := c.Plan.IDs()
	if !c.Plan.Active(time.Now()) || who.GalaxyUserID != c.Plan.Actor() {
		_ = c.Stop("actor_or_time_outside_window")
		return ErrStopped
	}
	switch op {
	case ReadEmptyArea:
		if c.Plan.ApprovalMode() == Automatic && c.Directory.IsGateway() &&
			target>>56 == 2 && target&((1<<56)-1) != 0 && c.Directory.TargetState(target) == access.TargetUnknown {
			return nil
		}
	case access.ReadArea:
		if (target == a || target == b) && c.Directory.AllowsTarget(target) {
			return nil
		}
	case access.WriteArea:
		if (target == c.Plan.Actor() || target == b) && c.Directory.AllowsTarget(target) {
			return nil
		}
	case access.ReadCommon, access.Disconnect:
		return nil
	}
	_ = c.Stop("unexpected_operation_or_target")
	return ErrStopped
}
func (c *Controller) Write(ctx context.Context, actor, target uint64, r *game.PawnRewards) (Commit, error) {
	return c.WriteObserved(ctx, actor, target, r, nil)
}
func (c *Controller) WriteObserved(ctx context.Context, actor, target uint64, r *game.PawnRewards, observe func(string, Request)) (Commit, error) {
	if ctx.Err() != nil || c.stopped.Load() {
		_ = c.Stop("cancelled_or_stopped_before_capture")
		return Commit{}, ErrStopped
	}
	request, err := c.Store.CaptureTrial(c.Plan, actor, target, r)
	if observe != nil && request.ID != "" {
		observe("trial_candidate_captured", request)
	}
	if request.ID != "" && c.ReviewDir != "" {
		file := filepath.Join(c.ReviewDir, request.ID+".request.json")
		if outputErr := WriteNewJSON(file, request); outputErr != nil {
			_ = c.Stop("review_output_failed")
			return Commit{}, outputErr
		}
	}
	if err != nil {
		_ = c.Stop("capture_refused")
		return Commit{}, err
	}
	if c.Plan.ApprovalMode() == Automatic {
		if observe != nil {
			observe("trial_automatic_policy_approved", request)
		}
		decision := Decision{Schema: 1, RequestID: request.ID, Digest: request.Digest, Approve: true, DisposableAssets: true, OriginUnknownAccepted: true, Method: Automatic}
		return c.commit(ctx, actor, target, request, decision, observe)
	}
	timer := time.NewTimer(time.Until(request.Deadline))
	defer timer.Stop()
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			_ = c.Stop("connection_cancelled")
			return Commit{}, ctx.Err()
		case <-timer.C:
			_ = c.Stop("review_timeout")
			return Commit{}, ErrReview
		case <-tick.C:
			var decision Decision
			err := ReadJSON(filepath.Join(c.ReviewDir, request.ID+".decision.json"), &decision)
			// A published decision may still be exclusively held on Windows.
			// Wait for the next poll under the original review deadline.
			if os.IsNotExist(err) || decisionSharingViolation(err) {
				continue
			}
			if err != nil || !decision.Approve || !decision.DisposableAssets || !decision.OriginUnknownAccepted || decision.Schema != 1 || decision.RequestID != request.ID || decision.Digest != request.Digest {
				_ = c.Stop("review_refused_or_mismatched")
				return Commit{}, ErrReview
			}
			return c.commit(ctx, actor, target, request, decision, observe)
		}
	}
}

func (c *Controller) commit(ctx context.Context, actor, target uint64, request Request, decision Decision, observe func(string, Request)) (Commit, error) {
	if p, ok := access.ParticipantFromContext(ctx); ok && c.Directory.Validate(ctx, p) != nil {
		_ = c.Stop("credential_revoked_before_commit")
		return Commit{}, ErrStopped
	}
	if ctx.Err() != nil || c.stopped.Load() || !c.Directory.AllowsTarget(actor) || !c.Directory.AllowsTarget(target) {
		_ = c.Stop("review_identity_revoked_or_cancelled")
		return Commit{}, ErrStopped
	}
	if observe != nil {
		observe("commit_begin", request)
	}
	commit, err := c.Store.CommitTrial(request, decision)
	if err != nil {
		_ = c.Stop("commit_failed_or_uncertain")
	}
	return commit, err
}
func ReadJSON(path string, value interface{}) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, (2<<20)+1))
	if err != nil || len(b) > 2<<20 {
		return ErrReview
	}
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.DisallowUnknownFields()
	if decoder.Decode(value) != nil || decoder.Decode(new(interface{})) != io.EOF {
		return ErrReview
	}
	return nil
}
func WriteNewJSON(path string, value interface{}) error {
	b, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	// Retain an exclusive reservation: cooperating publishers never replace a
	// decision, even on platforms where Rename replaces an existing destination.
	// A crash before publication leaves a reservation and fails closed on timeout.
	lock, err := os.OpenFile(path+".publish-lock", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if err = lock.Close(); err != nil {
		return err
	}
	if _, err = os.Lstat(path); !os.IsNotExist(err) {
		return errors.New("review path already exists or is inaccessible")
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".trial-publish-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // Exact newly-created private file, never recursive.
	_, err = f.Write(append(b, '\n'))
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	} // Atomic publication inside the operator-owned private directory.
	return err
}

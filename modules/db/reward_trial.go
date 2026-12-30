package db

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/atvaark/dragons-dogma-server/modules/game"
	"github.com/atvaark/dragons-dogma-server/modules/rewardtest"
	"github.com/atvaark/dragons-dogma-server/modules/userareawire"
	"github.com/boltdb/bolt"
)

var trialBucket = []byte("reward_trial_v1")
var trialFormat = []byte("ddda-reward-storage-v1-experiment")
var trialStateKey = []byte("state")

type trialState struct {
	RunID, Sender, Recipient, ActiveWindow, Pending string
	Requests, Accepted, Windows                     int
	Sent, Consumed                                  bool
	Uncertain                                       bool
}
type trialWindow struct {
	Plan     rewardtest.Plan
	Stopped  string
	Accepted int
}
type trialRecord struct {
	Request          rewardtest.Request
	Status, Response string
	Sequence         uint64
	ApprovalMethod   string `json:",omitempty"`
}
type trialApproval struct{ ID, Digest, Method string }

func trialGet(b *bolt.Bucket, key string, value interface{}) error {
	raw := b.Get([]byte(key))
	if raw == nil || json.Unmarshal(raw, value) != nil {
		return ErrRewardCorrupt
	}
	return nil
}
func trialPut(b *bolt.Bucket, key string, value interface{}) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return b.Put([]byte(key), raw)
}

func (db *boltDB) OpenTrial(p rewardtest.Plan) error {
	if p.Validate() != nil || !p.Active(db.rewardNow()) || db.rewardOptions.Mode != RewardModeNormal {
		return errors.New("active plan and normal storage required for trial")
	}
	return db.innerDB.Update(func(tx *bolt.Tx) error {
		if err := checkRewardSchema(tx); err != nil {
			return err
		}
		b := tx.Bucket(trialBucket)
		if b == nil {
			if tx.Bucket(communityBucket) != nil {
				return ErrRewardConflict
			}
			// Only a new empty reward dataset can acquire this explicit trial marker.
			for _, name := range [][]byte{pawnRewardBucketName, rewardStateBucket, rewardJournalBucket, sessionBucketName} {
				if tx.Bucket(name).Stats().KeyN != 0 {
					return errors.New("trial requires a fresh empty dedicated database")
				}
			}
			var err error
			b, err = tx.CreateBucket(trialBucket)
			if err != nil {
				return err
			}
			if err = tx.Bucket(rewardControlBucket).Put(rewardFormatKey, trialFormat); err != nil {
				return err
			}
			if err = trialPut(b, string(trialStateKey), trialState{RunID: p.RunID, Sender: p.Sender, Recipient: p.Recipient}); err != nil {
				return err
			}
		} else if err := verifyTrial(tx); err != nil {
			return err
		}
		var state trialState
		if err := trialGet(b, string(trialStateKey), &state); err != nil {
			return err
		}
		if state.Uncertain {
			return errors.New("trial outcome uncertain; automatic continuation is prohibited")
		}
		// A crash can occur after commit and before response bookkeeping. No
		// approval policy can continue from that unresolved state.
		if err := b.ForEach(func(key, raw []byte) error {
			if len(key) < 8 || string(key[:8]) != "request/" {
				return nil
			}
			var r trialRecord
			if json.Unmarshal(raw, &r) != nil {
				return ErrRewardCorrupt
			}
			if r.Status == "committed" && r.Response != "send_completed_not_client_receipt" {
				return errors.New("unresolved commit response; stop and inspect")
			}
			return nil
		}); err != nil {
			return err
		}
		if state.RunID != p.RunID || state.Sender != p.Sender || state.Recipient != p.Recipient || state.Windows >= 8 || state.Requests >= 16 || state.Accepted >= 8 {
			return rewardtest.ErrStopped
		}
		if b.Get([]byte("window/"+p.WindowID)) != nil {
			return errors.New("window IDs cannot be resumed or rearmed")
		}
		if p.Phase == "consume" && !state.Sent {
			return errors.New("send commit required before consume window")
		}
		if state.ActiveWindow != "" {
			var previous trialWindow
			if err := trialGet(b, "window/"+state.ActiveWindow, &previous); err != nil {
				return err
			}
			if previous.Stopped == "" {
				previous.Stopped = "superseded_or_restarted"
			}
			if err := trialPut(b, "window/"+state.ActiveWindow, previous); err != nil {
				return err
			}
		}
		if state.Pending != "" {
			var pending trialRecord
			if err := trialGet(b, "request/"+state.Pending, &pending); err != nil {
				return err
			}
			pending.Status = "abandoned_on_new_window"
			if err := trialPut(b, "request/"+state.Pending, pending); err != nil {
				return err
			}
			state.Pending = ""
		}
		state.ActiveWindow = p.WindowID
		state.Windows++
		if err := trialPut(b, "window/"+p.WindowID, trialWindow{Plan: p}); err != nil {
			return err
		}
		return trialPut(b, string(trialStateKey), state)
	})
}

func trialLoad(tx *bolt.Tx, p rewardtest.Plan) (*bolt.Bucket, trialState, trialWindow, error) {
	b := tx.Bucket(trialBucket)
	var state trialState
	var window trialWindow
	if b == nil {
		return nil, state, window, rewardtest.ErrStopped
	}
	if err := trialGet(b, string(trialStateKey), &state); err != nil {
		return b, state, window, err
	}
	if state.Uncertain {
		return b, state, window, rewardtest.ErrStopped
	}
	if err := trialGet(b, "window/"+p.WindowID, &window); err != nil {
		return b, state, window, err
	}
	a, _ := json.Marshal(p)
	c, _ := json.Marshal(window.Plan)
	if string(a) != string(c) || state.ActiveWindow != p.WindowID || window.Stopped != "" {
		return b, state, window, rewardtest.ErrStopped
	}
	return b, state, window, nil
}

func (db *boltDB) CheckTrial(p rewardtest.Plan) error {
	return db.innerDB.View(func(tx *bolt.Tx) error {
		_, state, window, err := trialLoad(tx, p)
		if err != nil {
			return err
		}
		if !p.Active(db.rewardNow()) || state.Pending != "" || state.Accepted >= 8 || window.Accepted >= p.MaxWrites || state.Requests >= 16 {
			return rewardtest.ErrStopped
		}
		return nil
	})
}

func (db *boltDB) StopTrial(p rewardtest.Plan, reason string) error {
	return db.innerDB.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(trialBucket)
		if b == nil {
			return rewardtest.ErrStopped
		}
		var window trialWindow
		if err := trialGet(b, "window/"+p.WindowID, &window); err != nil {
			return err
		}
		if window.Stopped == "" {
			window.Stopped = reason
		}
		if reason == "commit_failed_or_uncertain" || reason == "committed_response_failed" || reason == "response_audit_failed" {
			var state trialState
			if err := trialGet(b, string(trialStateKey), &state); err != nil {
				return err
			}
			state.Uncertain = true
			if err := trialPut(b, string(trialStateKey), state); err != nil {
				return err
			}
		}
		return trialPut(b, "window/"+p.WindowID, window)
	})
}

func (db *boltDB) CaptureTrial(p rewardtest.Plan, actor, target uint64, r *game.PawnRewards) (request rewardtest.Request, err error) {
	var denied error
	err = db.innerDB.Update(func(tx *bolt.Tx) error {
		b, state, window, err := trialLoad(tx, p)
		if err != nil {
			return err
		}
		stop := func(reason string) error {
			window.Stopped = reason
			denied = rewardtest.ErrStopped
			return trialPut(b, "window/"+p.WindowID, window)
		}
		if !p.Active(db.rewardNow()) || actor != p.Actor() || state.Requests >= 16 || state.Accepted >= 8 || window.Accepted >= p.MaxWrites {
			return stop("actor_time_or_budget")
		}
		if state.Pending != "" {
			return stop("concurrent_candidate")
		}
		before, err := loadRewardSnapshot(tx, target)
		if err != nil {
			return err
		}
		encoded, err := json.Marshal(r)
		if err != nil || len(encoded) > maxRewardJSON {
			return stop("invalid_candidate_encoding")
		}
		candidate, err := rewardImage(target, encoded)
		if err != nil {
			return stop("invalid_candidate")
		}
		kind, transitionErr := rewardtest.Transition(p, target, before.Rewards, candidate.Rewards)
		if _, err := userareawire.Pack(candidate.Physical); err != nil {
			kind, transitionErr = "unpackable", rewardtest.ErrReview
		}
		if kind == "single_test_reference_added" && state.Sent || kind == "test_reference_removed_not_delivery_proof" && state.Consumed {
			kind, transitionErr = "changed_operation_already_committed", rewardtest.ErrReview
		}
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return err
		}
		now := db.rewardNow().UTC()
		deadline := now.Add(p.CandidateLifetime())
		if p.Expires.Before(deadline) {
			deadline = p.Expires
		}
		request = rewardtest.Request{Schema: 1, ID: hex.EncodeToString(nonce[:]), Plan: p, Actor: actor, Target: target, Generation: before.Generation, BeforeRecordHash: before.RecordSHA256, BeforePhysical: before.Physical, CandidatePhysical: candidate.Physical, BeforeJSON: before.RecordJSON, CandidateJSON: encoded, Kind: kind, Captured: now, Deadline: deadline}
		request.Reviewable = transitionErr == nil
		request.Digest = request.CalculateDigest()
		record := trialRecord{Request: request, Status: "pending", Response: "not_committed"}
		state.Requests++
		if transitionErr != nil {
			record.Status = "rejected_transition"
			window.Stopped = kind
			denied = rewardtest.ErrReview
		} else {
			state.Pending = request.ID
		}
		if err := trialPut(b, "request/"+request.ID, record); err != nil {
			return err
		}
		if err := trialPut(b, "window/"+p.WindowID, window); err != nil {
			return err
		}
		return trialPut(b, string(trialStateKey), state)
	})
	if err != nil {
		return rewardtest.Request{}, err
	}
	return request, denied
}

func (db *boltDB) CommitTrial(request rewardtest.Request, decision rewardtest.Decision) (rewardtest.Commit, error) {
	if request.Plan.Validate() != nil || decision.ApprovalMode() != request.Plan.ApprovalMode() {
		return rewardtest.Commit{}, rewardtest.ErrReview
	}
	if !decision.Approve || !decision.DisposableAssets || !decision.OriginUnknownAccepted || decision.Schema != 1 || decision.RequestID != request.ID || decision.Digest != request.Digest || request.Digest != request.CalculateDigest() {
		return rewardtest.Commit{}, rewardtest.ErrReview
	}
	var r *game.PawnRewards
	if json.Unmarshal(request.CandidateJSON, &r) != nil {
		return rewardtest.Commit{}, rewardtest.ErrReview
	}
	result, err := db.writeReward(RewardWrite{Target: request.Target, Rewards: r, Origin: OriginOperator, ExpectedGeneration: request.Generation}, &trialApproval{request.ID, request.Digest, decision.ApprovalMode()})
	return rewardtest.Commit{Sequence: result.Sequence, OperationID: result.OperationID, Generation: result.AfterGeneration, RequestID: request.ID}, err
}

func (db *boltDB) trialCheck(tx *bolt.Tx, approval *trialApproval, before, candidate RewardSnapshot) (trialRecord, error) {
	var record trialRecord
	b := tx.Bucket(trialBucket)
	if b == nil {
		return record, rewardtest.ErrStopped
	}
	if err := trialGet(b, "request/"+approval.ID, &record); err != nil {
		return record, err
	}
	r := record.Request
	if record.Status != "pending" || !record.Request.Reviewable || approval.Method != r.Plan.ApprovalMode() {
		return trialRecord{}, rewardtest.ErrStopped
	}
	_, state, window, err := trialLoad(tx, r.Plan)
	if err != nil {
		return record, err
	}
	if record.Status != "pending" || state.Pending != r.ID || approval.Digest != r.Digest || r.Digest != r.CalculateDigest() || !r.Plan.Active(db.rewardNow()) || !db.rewardNow().Before(r.Deadline) || window.Accepted >= r.Plan.MaxWrites || state.Accepted >= 8 {
		return record, rewardtest.ErrStopped
	}
	if before.Target != r.Target || before.Generation != r.Generation || before.RecordSHA256 != r.BeforeRecordHash || rewardtest.Hash(before.Physical) != rewardtest.Hash(r.BeforePhysical) || candidate.PhysicalSHA256 != rewardtest.Hash(r.CandidatePhysical) || candidate.RecordSHA256 != rewardHash(r.CandidateJSON) {
		return record, ErrRewardConflict
	}
	kind, err := rewardtest.Transition(r.Plan, r.Target, before.Rewards, candidate.Rewards)
	if err != nil || kind != r.Kind {
		return record, rewardtest.ErrReview
	}
	if kind == "single_test_reference_added" && state.Sent || kind == "test_reference_removed_not_delivery_proof" && state.Consumed {
		return record, rewardtest.ErrStopped
	}
	return record, nil
}

func trialFinish(tx *bolt.Tx, record trialRecord, result RewardWriteResult) error {
	b := tx.Bucket(trialBucket)
	if b == nil || record.Request.ID == "" {
		return ErrRewardCorrupt
	}
	var state trialState
	var window trialWindow
	if err := trialGet(b, string(trialStateKey), &state); err != nil {
		return err
	}
	if err := trialGet(b, "window/"+record.Request.Plan.WindowID, &window); err != nil {
		return err
	}
	if result.Accepted {
		record.ApprovalMethod = record.Request.Plan.ApprovalMode()
		record.Status = "committed"
		record.Response = "not_recorded"
		record.Sequence = result.Sequence
		state.Accepted++
		window.Accepted++
		if record.Request.Kind == "single_test_reference_added" {
			state.Sent = true
		}
		if record.Request.Kind == "test_reference_removed_not_delivery_proof" {
			state.Consumed = true
		}
	} else {
		record.Status = "commit_refused"
		if window.Stopped == "" {
			window.Stopped = "commit_precondition_failed"
		}
	}
	if state.Pending == record.Request.ID {
		state.Pending = ""
	}
	if err := trialPut(b, "request/"+record.Request.ID, record); err != nil {
		return err
	}
	if err := trialPut(b, "window/"+window.Plan.WindowID, window); err != nil {
		return err
	}
	return trialPut(b, string(trialStateKey), state)
}

func (db *boltDB) RecordTrialResponse(id string, sent bool) error {
	return db.innerDB.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(trialBucket)
		if b == nil {
			return rewardtest.ErrStopped
		}
		var record trialRecord
		if err := trialGet(b, "request/"+id, &record); err != nil {
			return err
		}
		if record.Status != "committed" {
			return rewardtest.ErrStopped
		}
		value := "send_failed"
		if sent {
			value = "send_completed_not_client_receipt"
		}
		if record.Response != "not_recorded" && record.Response != value {
			return errors.New("response outcome already recorded")
		}
		record.Response = value
		if !sent {
			var state trialState
			if err := trialGet(b, string(trialStateKey), &state); err != nil {
				return err
			}
			state.Uncertain = true
			if err := trialPut(b, string(trialStateKey), state); err != nil {
				return err
			}
		}
		return trialPut(b, "request/"+id, record)
	})
}

func verifyTrial(tx *bolt.Tx) error {
	b := tx.Bucket(trialBucket)
	if b == nil {
		return nil
	}
	var state trialState
	if err := trialGet(b, string(trialStateKey), &state); err != nil {
		return err
	}
	if state.Windows > 8 || state.Requests > 16 || state.Accepted > 8 {
		return ErrRewardCorrupt
	}
	requests, accepted, windows, sent, consumed := 0, 0, 0, 0, 0
	windowCounts := map[string]int{}
	windowLimits := map[string]int{}
	err := b.ForEach(func(key, raw []byte) error {
		if string(key) == string(trialStateKey) {
			return nil
		}
		if len(key) >= 7 && string(key[:7]) == "window/" {
			var w trialWindow
			if json.Unmarshal(raw, &w) != nil || w.Plan.Validate() != nil {
				return ErrRewardCorrupt
			}
			if w.Plan.RunID != state.RunID || w.Plan.Sender != state.Sender || w.Plan.Recipient != state.Recipient || w.Accepted < 0 || w.Accepted > w.Plan.MaxWrites {
				return ErrRewardCorrupt
			}
			windowCounts[w.Plan.WindowID] = w.Accepted
			windows++
			return nil
		}
		if len(key) < 8 || string(key[:8]) != "request/" {
			return ErrRewardCorrupt
		}
		var r trialRecord
		if json.Unmarshal(raw, &r) != nil || r.Request.Digest != r.Request.CalculateDigest() || r.Request.Plan.RunID != state.RunID {
			return ErrRewardCorrupt
		}
		requests++
		before, err := rewardImage(r.Request.Target, r.Request.BeforeJSON)
		if err != nil {
			return err
		}
		after, err := rewardImage(r.Request.Target, r.Request.CandidateJSON)
		if err != nil {
			return err
		}
		if before.RecordSHA256 != r.Request.BeforeRecordHash || before.PhysicalSHA256 != rewardtest.Hash(r.Request.BeforePhysical) || after.PhysicalSHA256 != rewardtest.Hash(r.Request.CandidatePhysical) {
			return ErrRewardCorrupt
		}
		if r.Status == "committed" {
			accepted++
			windowLimits[r.Request.Plan.WindowID]++
			if r.Request.Kind == "single_test_reference_added" {
				sent++
			}
			if r.Request.Kind == "test_reference_removed_not_delivery_proof" {
				consumed++
			}
			entry, err := decodeJournalEntry(userIDToKey(r.Sequence), tx.Bucket(rewardJournalBucket).Get(userIDToKey(r.Sequence)))
			if err != nil || !entry.Result.Accepted || entry.Result.TrialRequest != r.Request.ID {
				return ErrRewardCorrupt
			}
			if r.ApprovalMethod != "" && r.ApprovalMethod != r.Request.Plan.ApprovalMode() {
				return ErrRewardCorrupt
			}
			if r.Request.Plan.ApprovalMode() == rewardtest.Automatic && (r.ApprovalMethod != rewardtest.Automatic || entry.Result.TrialApproval != rewardtest.Automatic) {
				return ErrRewardCorrupt
			}
			if r.Response != "not_recorded" && r.Response != "send_failed" && r.Response != "send_completed_not_client_receipt" {
				return ErrRewardCorrupt
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if requests != state.Requests || accepted != state.Accepted || windows != state.Windows {
		return ErrRewardCorrupt
	}
	if sent > 1 || consumed > 1 || state.Sent != (sent == 1) || state.Consumed != (consumed == 1) || consumed > sent {
		return ErrRewardCorrupt
	}
	for window, count := range windowCounts {
		if windowLimits[window] != count {
			return ErrRewardCorrupt
		}
	}
	return nil
}

type TrialStatus struct {
	RequestID, Window, Phase, Kind, ActorHex, TargetHex, Status, Response string
	Sequence, CheckpointGeneration                                        uint64
	BeforeSHA256, CandidateSHA256                                         string
	Approval                                                              string
}

type TrialOverview struct {
	Run            string          `json:"run"`
	Window         rewardtest.Plan `json:"window"`
	Stopped        string          `json:"stopped"`
	Pending        string          `json:"pending"`
	Uncertain      bool            `json:"uncertain"`
	Sent           bool            `json:"sent"`
	Consumed       bool            `json:"consumed"`
	Windows        int             `json:"windows_used"`
	Requests       int             `json:"candidates_used"`
	Accepted       int             `json:"writes_used"`
	WindowAccepted int             `json:"window_writes_used"`
	Records        []TrialStatus   `json:"records"`
}

func ReadTrialStatus(path string) ([]TrialStatus, error) {
	overview, err := ReadTrialOverview(path)
	return overview.Records, err
}

func ReadTrialOverview(path string) (overview TrialOverview, err error) {
	database, err := openRewardReadOnly(path)
	if err != nil {
		return overview, err
	}
	defer database.Close()
	err = database.View(func(tx *bolt.Tx) error {
		if _, err := verifyRewardTransaction(tx); err != nil {
			return err
		}
		b := tx.Bucket(trialBucket)
		if b == nil {
			return rewardtest.ErrStopped
		}
		var state trialState
		var window trialWindow
		if err := trialGet(b, string(trialStateKey), &state); err != nil {
			return err
		}
		if err := trialGet(b, "window/"+state.ActiveWindow, &window); err != nil {
			return err
		}
		overview = TrialOverview{Run: state.RunID, Window: window.Plan, Stopped: window.Stopped, Pending: state.Pending, Uncertain: state.Uncertain, Sent: state.Sent, Consumed: state.Consumed, Windows: state.Windows, Requests: state.Requests, Accepted: state.Accepted, WindowAccepted: window.Accepted, Records: []TrialStatus{}}
		return b.ForEach(func(key, raw []byte) error {
			if len(key) < 8 || string(key[:8]) != "request/" {
				return nil
			}
			var r trialRecord
			if json.Unmarshal(raw, &r) != nil {
				return ErrRewardCorrupt
			}
			q := r.Request
			if r.Status == "committed" && r.Response != "send_completed_not_client_receipt" {
				overview.Uncertain = true
			}
			overview.Records = append(overview.Records, TrialStatus{q.ID, q.Plan.WindowID, q.Plan.Phase, q.Kind, fmt.Sprintf("%016x", q.Actor), fmt.Sprintf("%016x", q.Target), r.Status, r.Response, r.Sequence, q.Generation, rewardtest.Hash(q.BeforePhysical), rewardtest.Hash(q.CandidatePhysical), q.Plan.ApprovalMode()})
			return nil
		})
	})
	return overview, err
}

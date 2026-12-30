package db

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"time"

	"github.com/atvaark/dragons-dogma-server/modules/game"
	"github.com/atvaark/dragons-dogma-server/modules/rewardtest"
	"github.com/atvaark/dragons-dogma-server/modules/userareawire"
	"github.com/boltdb/bolt"
)

type RewardStorageMode string

const (
	RewardModeNormal  RewardStorageMode = "normal"
	RewardModeGuarded RewardStorageMode = "guarded"
)

type RewardOrigin string

const (
	OriginUnknown RewardOrigin = "unknown"
	// OriginConfirmed is a trusted caller's assertion, NOT a verifier. No network
	// packet or FastData claim is converted into this assertion by this server.
	OriginConfirmed RewardOrigin = "confirmed_generation"
	OriginAmbiguous RewardOrigin = "ambiguous"
	OriginOperator  RewardOrigin = "operator_approved_origin_unknown"
)

var (
	ErrRewardConflict            = errors.New("reward generation conflict")
	ErrRewardOriginUnknown       = errors.New("reward write origin unknown")
	ErrRewardOriginAmbiguous     = errors.New("reward write origin ambiguous")
	ErrRewardCorrupt             = errors.New("reward storage integrity failure")
	ErrRewardJournalCapacity     = errors.New("reward journal entry exceeds configured capacity")
	ErrRewardGenerationExhausted = errors.New("reward generation exhausted")
	ErrRewardUnpackable          = errors.New("reward candidate exceeds original wire capacity")
)

type RewardStorageOptions struct {
	Mode              RewardStorageMode
	JournalMaxBytes   uint64
	JournalMaxEntries uint64
	JournalTTL        time.Duration
}

func (o RewardStorageOptions) normalized() (RewardStorageOptions, error) {
	if o.Mode == "" {
		o.Mode = RewardModeNormal
	}
	if o.JournalMaxBytes == 0 {
		o.JournalMaxBytes = 16 << 20
	}
	if o.JournalMaxEntries == 0 {
		o.JournalMaxEntries = 256
	}
	if o.JournalTTL == 0 {
		o.JournalTTL = 24 * time.Hour
	}
	if o.Mode != RewardModeNormal && o.Mode != RewardModeGuarded || o.JournalMaxBytes < 4096 || o.JournalMaxBytes > 1<<30 || o.JournalMaxEntries > 4096 || o.JournalTTL < time.Second || o.JournalTTL > 365*24*time.Hour {
		return o, errors.New("invalid reward storage options")
	}
	return o, nil
}

// Existing game.Database remains unchanged. This API is for trusted internal
// callers and local maintenance, not a new game protocol or HTTP endpoint.
type RewardDatabase interface {
	Database
	GetRewardSnapshot(uint64) (RewardSnapshot, error)
	WriteReward(RewardWrite) (RewardWriteResult, error)
	CompareAndSwapPawnRewards(uint64, uint64, *game.PawnRewards) (RewardWriteResult, error)
	RewardHistory(RewardHistoryQuery) ([]RewardJournalEntry, error)
	PruneRewardJournal() error
	BackupTo(string) error
}

type RewardImage struct {
	Exists         bool   `json:"exists"`
	Versioned      bool   `json:"versioned"`
	Generation     uint64 `json:"generation"`
	Representation string `json:"representation"`
	RecordSHA256   string `json:"record_sha256"`
	PhysicalSHA256 string `json:"physical_sha256"`
	RecordJSON     []byte `json:"record_json_base64,omitempty"`
	Physical       []byte `json:"physical"`
}

type RewardSnapshot struct {
	RewardImage
	Target  uint64            `json:"target"`
	Rewards *game.PawnRewards `json:"-"`
}

type RewardWrite struct {
	Target             uint64
	Rewards            *game.PawnRewards
	Origin             RewardOrigin
	ExpectedGeneration uint64
}

type RewardWriteResult struct {
	OperationID        string       `json:"operation_id"`
	Sequence           uint64       `json:"sequence"`
	Target             uint64       `json:"target"`
	Origin             RewardOrigin `json:"origin"`
	ExpectedGeneration uint64       `json:"expected_generation"`
	Classification     string       `json:"classification"`
	Accepted           bool         `json:"accepted"`
	Reason             string       `json:"reason"`
	BeforeGeneration   uint64       `json:"before_generation"`
	AfterGeneration    uint64       `json:"after_generation"`
	IdenticalPhysical  bool         `json:"identical_physical"`
	TrialRequest       string       `json:"trial_request,omitempty"`
	TrialWindow        string       `json:"trial_window,omitempty"`
	TrialPhase         string       `json:"trial_phase,omitempty"`
	TrialActor         uint64       `json:"trial_actor,omitempty"`
	TrialApproval      string       `json:"trial_approval,omitempty"`
}

type RewardJournalEntry struct {
	Schema  int               `json:"schema"`
	TimeUTC time.Time         `json:"time_utc"`
	Result  RewardWriteResult `json:"result"`
	Before  RewardImage       `json:"before"`
	After   RewardImage       `json:"after"`
	// Rejected candidates never become head. Accepted candidate equals After.
	Candidate *RewardImage `json:"rejected_candidate,omitempty"`
}

type RewardHistoryQuery struct {
	Target        *uint64
	AfterSequence uint64
	Limit         int
}

type rewardVersion struct {
	Generation     uint64
	RecordSHA256   string
	PhysicalSHA256 string
	Representation string
}

var (
	rewardStateBucket   = []byte("reward_state_v1")
	rewardJournalBucket = []byte("reward_journal_v1")
	rewardControlBucket = []byte("reward_control_v1")
	rewardFormatKey     = []byte("format")
	rewardFormat        = []byte("ddda-reward-storage-v1")
	rewardBytesKey      = []byte("journal_bytes")
	rewardCountKey      = []byte("journal_count")
)

const maxRewardJSON = 256 << 10
const maxRewardJournalEntry = 2 << 20

func initRewardStorage(tx *bolt.Tx) error {
	control := tx.Bucket(rewardControlBucket)
	if control == nil {
		if tx.Bucket(rewardStateBucket) != nil || tx.Bucket(rewardJournalBucket) != nil {
			return ErrRewardCorrupt
		}
		var err error
		control, err = tx.CreateBucket(rewardControlBucket)
		if err != nil {
			return err
		}
		if err = control.Put(rewardFormatKey, rewardFormat); err != nil {
			return err
		}
		if err = control.Put(rewardBytesKey, userIDToKey(0)); err != nil {
			return err
		}
		if err = control.Put(rewardCountKey, userIDToKey(0)); err != nil {
			return err
		}
		if _, err = tx.CreateBucket(rewardStateBucket); err != nil {
			return err
		}
		_, err = tx.CreateBucket(rewardJournalBucket)
		return err
	}
	return checkRewardSchema(tx)
}

func checkRewardSchema(tx *bolt.Tx) error {
	c := tx.Bucket(rewardControlBucket)
	if c == nil {
		return ErrRewardCorrupt
	}
	formatOK := bytes.Equal(c.Get(rewardFormatKey), rewardFormat) && tx.Bucket(trialBucket) == nil || bytes.Equal(c.Get(rewardFormatKey), trialFormat) && tx.Bucket(trialBucket) != nil
	if !formatOK || len(c.Get(rewardBytesKey)) != 8 || len(c.Get(rewardCountKey)) != 8 || tx.Bucket(rewardStateBucket) == nil || tx.Bucket(rewardJournalBucket) == nil {
		return ErrRewardCorrupt
	}
	return nil
}

func rewardHash(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func rewardImage(target uint64, encoded []byte) (RewardSnapshot, error) {
	s := RewardSnapshot{Target: target}
	s.Representation = "missing"
	if encoded != nil {
		if len(encoded) > maxRewardJSON {
			return s, ErrRewardCorrupt
		}
		var r *game.PawnRewards
		decoder := json.NewDecoder(bytes.NewReader(encoded))
		decoder.DisallowUnknownFields() // Do not copy arbitrary non-reward fields into the journal.
		if decoder.Decode(&r) != nil || decoder.Decode(new(interface{})) != io.EOF || r.ValidateStorageBounds() != nil || r.PawnUserID != target {
			return s, ErrRewardCorrupt
		}
		s.Rewards = r
		s.Exists = true
		s.RecordJSON = append([]byte(nil), encoded...)
		s.RecordSHA256 = rewardHash(encoded)
		s.Representation = "legacy_projection"
		if r.UserArea != nil {
			s.Representation = "lossless"
		}
	}
	var err error
	s.Physical, err = game.PawnRewardsPhysical(s.Rewards)
	if err != nil {
		return s, err
	}
	s.PhysicalSHA256 = rewardHash(s.Physical)
	return s, nil
}

func loadRewardSnapshot(tx *bolt.Tx, target uint64) (RewardSnapshot, error) {
	b := tx.Bucket(pawnRewardBucketName)
	if b == nil {
		return RewardSnapshot{}, ErrRewardCorrupt
	}
	s, err := rewardImage(target, b.Get(userIDToKey(target)))
	if err != nil {
		return s, err
	}
	state := tx.Bucket(rewardStateBucket)
	if state == nil {
		return s, nil
	} // Read-only legacy database; no migration.
	if err := checkRewardSchema(tx); err != nil {
		return s, err
	}
	if raw := state.Get(userIDToKey(target)); raw != nil {
		var v rewardVersion
		if json.Unmarshal(raw, &v) != nil || !s.Exists || v.Generation == 0 || v.RecordSHA256 != s.RecordSHA256 || v.PhysicalSHA256 != s.PhysicalSHA256 || v.Representation != s.Representation {
			return s, ErrRewardCorrupt
		}
		s.Generation, s.Versioned = v.Generation, true
	}
	return s, nil
}

func (db *boltDB) GetRewardSnapshot(target uint64) (s RewardSnapshot, err error) {
	err = db.innerDB.View(func(tx *bolt.Tx) error { s, err = loadRewardSnapshot(tx, target); return err })
	return s, err
}

func (db *boltDB) CompareAndSwapPawnRewards(target, expected uint64, r *game.PawnRewards) (RewardWriteResult, error) {
	return db.WriteReward(RewardWrite{Target: target, Rewards: r, Origin: OriginConfirmed, ExpectedGeneration: expected})
}

func (db *boltDB) WriteReward(w RewardWrite) (RewardWriteResult, error) {
	return db.writeReward(w, nil)
}
func (db *boltDB) writeReward(w RewardWrite, approval *trialApproval) (RewardWriteResult, error) {
	return db.checkedReward(w, approval, nil)
}
func (db *boltDB) checkedReward(w RewardWrite, approval *trialApproval, check *communityCheck) (RewardWriteResult, error) {
	if w.Rewards.ValidateStorageBounds() != nil || w.Rewards.PawnUserID != w.Target {
		return RewardWriteResult{}, errors.New("invalid reward candidate")
	}
	if w.Origin == "" {
		w.Origin = OriginUnknown
	}
	if w.Origin != OriginUnknown && w.Origin != OriginConfirmed && w.Origin != OriginAmbiguous && !(w.Origin == OriginOperator && approval != nil) {
		return RewardWriteResult{}, errors.New("invalid reward origin")
	}
	// A generation on an unproven origin must not silently become confirmed.
	if w.Origin != OriginConfirmed && w.Origin != OriginOperator && w.ExpectedGeneration != 0 {
		return RewardWriteResult{}, errors.New("unproven reward generation")
	}
	encoded, err := json.Marshal(w.Rewards)
	if err != nil || len(encoded) > maxRewardJSON {
		return RewardWriteResult{}, errors.New("invalid reward candidate encoding")
	}
	candidate, err := rewardImage(w.Target, encoded)
	if err != nil {
		return RewardWriteResult{}, err
	}
	_, packErr := userareawire.Pack(candidate.Physical)
	var result RewardWriteResult
	var decisionErr error
	err = db.innerDB.Update(func(tx *bolt.Tx) error {
		if err := checkRewardSchema(tx); err != nil {
			return err
		}
		if tx.Bucket(trialBucket) != nil && approval == nil {
			return rewardtest.ErrStopped
		}
		before, err := loadRewardSnapshot(tx, w.Target)
		if err != nil {
			return err
		}
		result = RewardWriteResult{Target: w.Target, Origin: w.Origin, ExpectedGeneration: w.ExpectedGeneration, BeforeGeneration: before.Generation, AfterGeneration: before.Generation, IdenticalPhysical: bytes.Equal(before.Physical, candidate.Physical)}
		if (tx.Bucket(communityBucket) != nil) != (check != nil) {
			return ErrRewardConflict
		}
		if check != nil {
			if packErr != nil {
				return ErrRewardUnpackable
			}
			if err := check.validate(tx, before, candidate, result.IdenticalPhysical); err != nil {
				return err
			}
			if result.IdenticalPhysical {
				result.Accepted = true
				return nil
			}
		}
		var trial trialRecord
		var trialErr error
		if approval != nil {
			trial, trialErr = db.trialCheck(tx, approval, before, candidate)
			if trial.Request.ID == "" {
				return trialErr
			}
			result.TrialRequest = trial.Request.ID
			result.TrialWindow = trial.Request.Plan.WindowID
			result.TrialPhase = trial.Request.Plan.Phase
			result.TrialActor = trial.Request.Actor
			result.TrialApproval = trial.Request.Plan.ApprovalMode()
		}
		switch {
		case packErr != nil:
			result.Classification, result.Reason, decisionErr = "unpackable", "wire_capacity_exceeded", ErrRewardUnpackable
		case trialErr != nil:
			result.Classification, result.Reason, decisionErr = "experimental_refused", "operator_checkpoint_or_window_failed", trialErr
		case w.Origin == OriginAmbiguous:
			result.Classification, result.Reason, decisionErr = "ambiguous", "ambiguous_origin", ErrRewardOriginAmbiguous
		case w.Origin == OriginConfirmed && w.ExpectedGeneration < before.Generation:
			result.Classification, result.Reason, decisionErr = "confirmed_stale", "stale_generation", ErrRewardConflict
		case w.Origin == OriginConfirmed && w.ExpectedGeneration > before.Generation:
			result.Classification, result.Reason, decisionErr = "generation_ahead", "generation_not_current", ErrRewardConflict
		case w.Origin == OriginUnknown && db.rewardOptions.Mode == RewardModeGuarded:
			result.Classification, result.Reason, decisionErr = "unknown", "unknown_origin_guarded", ErrRewardOriginUnknown
		default:
			result.Accepted = true
			result.Classification = "confirmed_current"
			if w.Origin == OriginUnknown {
				result.Classification = "unknown_accepted_normal"
			}
			if w.Origin == OriginOperator {
				result.Classification = "operator_approved_unknown_origin"
			}
			if before.Generation == math.MaxUint64 {
				return ErrRewardGenerationExhausted
			}
			result.AfterGeneration = before.Generation + 1
		}
		after := before.RewardImage
		if result.Accepted {
			candidate.Versioned, candidate.Generation = true, result.AfterGeneration
			after = candidate.RewardImage
			if err := tx.Bucket(pawnRewardBucketName).Put(userIDToKey(w.Target), encoded); err != nil {
				return err
			}
			version := rewardVersion{candidate.Generation, candidate.RecordSHA256, candidate.PhysicalSHA256, candidate.Representation}
			raw, err := json.Marshal(version)
			if err != nil {
				return err
			}
			if err = tx.Bucket(rewardStateBucket).Put(userIDToKey(w.Target), raw); err != nil {
				return err
			}
		}
		journal := tx.Bucket(rewardJournalBucket)
		if journal.Sequence() == math.MaxUint64 {
			return ErrRewardGenerationExhausted
		}
		seq, err := journal.NextSequence()
		if err != nil {
			return err
		}
		result.Sequence, result.OperationID = seq, fmt.Sprintf("storage-%016x", seq)
		if approval != nil {
			if err := trialFinish(tx, trial, result); err != nil {
				return err
			}
		}
		entry := RewardJournalEntry{Schema: 1, TimeUTC: db.rewardNow().UTC(), Result: result, Before: before.RewardImage, After: after}
		if !result.Accepted {
			entry.Candidate = &candidate.RewardImage
		}
		raw, err := json.Marshal(entry)
		if err != nil {
			return err
		}
		if len(raw) > maxRewardJournalEntry || uint64(len(raw)+8) > db.rewardOptions.JournalMaxBytes {
			return ErrRewardJournalCapacity
		}
		if err = journal.Put(userIDToKey(seq), raw); err != nil {
			return err
		}
		control := tx.Bucket(rewardControlBucket)
		bytesUsed := binary.BigEndian.Uint64(control.Get(rewardBytesKey))
		count := binary.BigEndian.Uint64(control.Get(rewardCountKey))
		if bytesUsed > math.MaxUint64-uint64(len(raw)+8) || count == math.MaxUint64 {
			return ErrRewardCorrupt
		}
		if err = control.Put(rewardBytesKey, userIDToKey(bytesUsed+uint64(len(raw)+8))); err != nil {
			return err
		}
		if err = control.Put(rewardCountKey, userIDToKey(count+1)); err != nil {
			return err
		}
		if err = pruneRewardJournal(tx, db.rewardOptions, entry.TimeUTC); err != nil {
			return err
		}
		if db.beforeRewardCommit != nil {
			return db.beforeRewardCommit(tx)
		}
		return nil
	})
	if err != nil {
		return RewardWriteResult{}, err
	} // No uncommitted receipt.
	return result, decisionErr // Rejection event committed without changing head.
}

func pruneRewardJournal(tx *bolt.Tx, options RewardStorageOptions, now time.Time) error {
	if err := checkRewardSchema(tx); err != nil {
		return err
	}
	b, control := tx.Bucket(rewardJournalBucket), tx.Bucket(rewardControlBucket)
	used, count := binary.BigEndian.Uint64(control.Get(rewardBytesKey)), binary.BigEndian.Uint64(control.Get(rewardCountKey))
	if tx.Bucket(trialBucket) != nil {
		if used > options.JournalMaxBytes || count > options.JournalMaxEntries {
			return ErrRewardJournalCapacity
		}
		return nil
	}
	cursor := b.Cursor()
	for key, raw := cursor.First(); key != nil; key, raw = cursor.Next() {
		var entry RewardJournalEntry
		if len(key) != 8 || len(raw) > maxRewardJournalEntry || json.Unmarshal(raw, &entry) != nil {
			return ErrRewardCorrupt
		}
		expired := !entry.TimeUTC.After(now.Add(-options.JournalTTL))
		if !expired && used <= options.JournalMaxBytes && count <= options.JournalMaxEntries {
			break // Retain a contiguous suffix; wall-clock rollback may defer TTL expiry.
		}
		size := uint64(len(key) + len(raw))
		if size > used || count == 0 {
			return ErrRewardCorrupt
		}
		if err := cursor.Delete(); err != nil {
			return err
		}
		used, count = used-size, count-1
	}
	if err := control.Put(rewardBytesKey, userIDToKey(used)); err != nil {
		return err
	}
	return control.Put(rewardCountKey, userIDToKey(count))
}

func (db *boltDB) PruneRewardJournal() error {
	return db.innerDB.Update(func(tx *bolt.Tx) error { return pruneRewardJournal(tx, db.rewardOptions, db.rewardNow().UTC()) })
}

func rewardHistory(tx *bolt.Tx, q RewardHistoryQuery) ([]RewardJournalEntry, error) {
	if q.Limit == 0 {
		q.Limit = 20
	}
	if q.Limit < 1 || q.Limit > 256 {
		return nil, errors.New("history limit must be 1..256")
	}
	entries := make([]RewardJournalEntry, 0)
	b := tx.Bucket(rewardJournalBucket)
	if b == nil {
		if tx.Bucket(rewardControlBucket) != nil || tx.Bucket(rewardStateBucket) != nil {
			return nil, ErrRewardCorrupt
		}
		return entries, nil
	}
	if err := checkRewardSchema(tx); err != nil {
		return nil, err
	}
	if q.AfterSequence == math.MaxUint64 {
		return entries, nil
	}
	c := b.Cursor()
	for k, v := c.Seek(userIDToKey(q.AfterSequence + 1)); k != nil && len(entries) < q.Limit; k, v = c.Next() {
		entry, err := decodeJournalEntry(k, v)
		if err != nil {
			return nil, err
		}
		if q.Target == nil || *q.Target == entry.Result.Target {
			entries = append(entries, entry)
		}
	}
	return entries, nil
}

func (db *boltDB) RewardHistory(q RewardHistoryQuery) (entries []RewardJournalEntry, err error) {
	err = db.innerDB.View(func(tx *bolt.Tx) error { entries, err = rewardHistory(tx, q); return err })
	return entries, err
}

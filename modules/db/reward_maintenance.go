package db

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/boltdb/bolt"
)

type RewardIntegrityReport struct {
	Schema            string `json:"schema"`
	TransactionID     int    `json:"transaction_id"`
	Rewards           uint64 `json:"rewards"`
	VersionedRecords  uint64 `json:"versioned_records"`
	LegacyProjections uint64 `json:"legacy_projections"`
	JournalEntries    uint64 `json:"journal_entries"`
	JournalBytes      uint64 `json:"journal_bytes"`
	LastSequence      uint64 `json:"last_sequence"`
}

func validateRewardImage(target uint64, image RewardImage) error {
	var encoded []byte
	if image.Exists {
		encoded = image.RecordJSON
	} else if len(image.RecordJSON) != 0 {
		return ErrRewardCorrupt
	}
	if image.Exists && len(encoded) == 0 {
		return ErrRewardCorrupt
	}
	s, err := rewardImage(target, encoded)
	if err != nil {
		return err
	}
	if image.RecordSHA256 != s.RecordSHA256 || image.PhysicalSHA256 != s.PhysicalSHA256 || image.Representation != s.Representation || !bytes.Equal(image.Physical, s.Physical) || image.Exists != s.Exists || image.Versioned != (image.Generation > 0) || image.Versioned && !image.Exists {
		return ErrRewardCorrupt
	}
	return nil
}

func equalRewardImage(a, b RewardImage) bool {
	return a.Exists == b.Exists && a.Versioned == b.Versioned && a.Generation == b.Generation && a.Representation == b.Representation && a.RecordSHA256 == b.RecordSHA256 && a.PhysicalSHA256 == b.PhysicalSHA256 && bytes.Equal(a.RecordJSON, b.RecordJSON) && bytes.Equal(a.Physical, b.Physical)
}

func decodeJournalEntry(key, raw []byte) (e RewardJournalEntry, err error) {
	if len(key) != 8 || len(raw) > maxRewardJournalEntry || json.Unmarshal(raw, &e) != nil {
		return e, ErrRewardCorrupt
	}
	r := e.Result
	if r.TrialApproval != "" && r.TrialApproval != "manual" && r.TrialApproval != "automatic" {
		return e, ErrRewardCorrupt
	}
	if r.Origin != OriginConfirmed && r.Origin != OriginUnknown && r.Origin != OriginAmbiguous && r.Origin != OriginOperator {
		return e, ErrRewardCorrupt
	}
	seq := binary.BigEndian.Uint64(key)
	if e.Schema != 1 || seq == 0 || r.Sequence != seq || r.OperationID != fmt.Sprintf("storage-%016x", seq) || e.TimeUTC.IsZero() || r.BeforeGeneration != e.Before.Generation || r.AfterGeneration != e.After.Generation {
		return e, ErrRewardCorrupt
	}
	if err := validateRewardImage(r.Target, e.Before); err != nil {
		return e, err
	}
	if err := validateRewardImage(r.Target, e.After); err != nil {
		return e, err
	}
	candidate := e.After
	if r.Accepted {
		if e.Before.Generation == ^uint64(0) || e.After.Generation != e.Before.Generation+1 || !e.After.Versioned || e.Candidate != nil || r.Reason != "" {
			return e, ErrRewardCorrupt
		}
		if r.Origin == OriginConfirmed {
			if r.Classification != "confirmed_current" || r.ExpectedGeneration != r.BeforeGeneration {
				return e, ErrRewardCorrupt
			}
		} else if r.Origin == OriginOperator {
			if r.Classification != "operator_approved_unknown_origin" || r.ExpectedGeneration != r.BeforeGeneration || r.TrialRequest == "" || r.TrialWindow == "" || (r.TrialPhase != "send" && r.TrialPhase != "consume") {
				return e, ErrRewardCorrupt
			}
		} else if r.Origin != OriginUnknown || r.Classification != "unknown_accepted_normal" || r.ExpectedGeneration != 0 {
			return e, ErrRewardCorrupt
		}
	} else {
		if e.Candidate == nil || !equalRewardImage(e.Before, e.After) {
			return e, ErrRewardCorrupt
		}
		candidate = *e.Candidate
		if err := validateRewardImage(r.Target, candidate); err != nil {
			return e, err
		}
		if candidate.Versioned || candidate.Generation != 0 || !candidate.Exists {
			return e, ErrRewardCorrupt
		}
		switch r.Classification {
		case "confirmed_stale":
			if r.Origin != OriginConfirmed || r.ExpectedGeneration >= r.BeforeGeneration || r.Reason != "stale_generation" {
				return e, ErrRewardCorrupt
			}
		case "generation_ahead":
			if r.Origin != OriginConfirmed || r.ExpectedGeneration <= r.BeforeGeneration || r.Reason != "generation_not_current" {
				return e, ErrRewardCorrupt
			}
		case "unknown":
			if r.Origin != OriginUnknown || r.ExpectedGeneration != 0 || r.Reason != "unknown_origin_guarded" {
				return e, ErrRewardCorrupt
			}
		case "ambiguous":
			if r.Origin != OriginAmbiguous || r.ExpectedGeneration != 0 || r.Reason != "ambiguous_origin" {
				return e, ErrRewardCorrupt
			}
		case "unpackable":
			if r.Reason != "wire_capacity_exceeded" {
				return e, ErrRewardCorrupt
			}
		case "experimental_refused":
			if r.Origin != OriginOperator || r.Reason != "operator_checkpoint_or_window_failed" || r.TrialRequest == "" {
				return e, ErrRewardCorrupt
			}
		default:
			return e, ErrRewardCorrupt
		}
	}
	if !candidate.Exists || r.IdenticalPhysical != bytes.Equal(e.Before.Physical, candidate.Physical) {
		return e, ErrRewardCorrupt
	}
	return e, nil
}

func verifyRewardTransaction(tx *bolt.Tx) (report RewardIntegrityReport, err error) {
	report.TransactionID = tx.ID()
	// Drain every result: Tx.Check runs in its own goroutine.
	for checkErr := range tx.Check() {
		if checkErr != nil {
			err = errors.New("Bolt page integrity check failed")
		}
	}
	if err != nil {
		return report, err
	}
	for _, name := range [][]byte{pawnRewardBucketName, dragonBucketName, sessionBucketName} {
		if tx.Bucket(name) == nil {
			return report, ErrRewardCorrupt
		}
	}
	report.Schema = "legacy"
	if tx.Bucket(rewardControlBucket) != nil || tx.Bucket(rewardStateBucket) != nil || tx.Bucket(rewardJournalBucket) != nil {
		if err := checkRewardSchema(tx); err != nil {
			return report, err
		}
		report.Schema = string(tx.Bucket(rewardControlBucket).Get(rewardFormatKey))
	}
	ledger := tx.Bucket(communityBucket)
	if ledger != nil && (report.Schema != string(rewardFormat) || verifyLedger(ledger) != nil) {
		return report, ErrRewardCorrupt
	}
	err = tx.Bucket(pawnRewardBucketName).ForEach(func(key, raw []byte) error {
		if len(key) != 8 || raw == nil {
			return ErrRewardCorrupt
		}
		s, err := loadRewardSnapshot(tx, binary.BigEndian.Uint64(key))
		if err != nil {
			return err
		}
		if ledger != nil && verifyActiveRefs(ledger, s) != nil {
			return ErrRewardCorrupt
		}
		report.Rewards++
		if s.Versioned {
			report.VersionedRecords++
		}
		if s.Representation == "legacy_projection" {
			report.LegacyProjections++
		}
		return nil
	})
	if err != nil || report.Schema == "legacy" {
		return report, err
	}
	err = tx.Bucket(rewardStateBucket).ForEach(func(key, value []byte) error {
		if len(key) != 8 || value == nil {
			return ErrRewardCorrupt
		}
		s, err := loadRewardSnapshot(tx, binary.BigEndian.Uint64(key))
		if err != nil || !s.Versioned {
			return ErrRewardCorrupt
		}
		return nil
	})
	if err != nil {
		return report, err
	}
	// Retention removes only a prefix. Every retained target chain and its last
	// head must therefore still agree exactly, even after pruning.
	last := make(map[uint64]RewardImage)
	var previousSequence uint64
	b := tx.Bucket(rewardJournalBucket)
	report.LastSequence = b.Sequence()
	err = b.ForEach(func(key, raw []byte) error {
		e, err := decodeJournalEntry(key, raw)
		if err != nil {
			return err
		}
		if e.Result.Sequence > report.LastSequence {
			return ErrRewardCorrupt
		}
		if previousSequence != 0 && e.Result.Sequence != previousSequence+1 {
			return ErrRewardCorrupt
		}
		previousSequence = e.Result.Sequence
		if previous, ok := last[e.Result.Target]; ok {
			if !equalRewardImage(previous, e.Before) {
				return ErrRewardCorrupt
			}
		}
		last[e.Result.Target] = e.After
		report.JournalEntries++
		report.JournalBytes += uint64(len(key) + len(raw))
		return nil
	})
	if err != nil {
		return report, err
	}
	if previousSequence != 0 && previousSequence != report.LastSequence {
		return report, ErrRewardCorrupt
	}
	for target, image := range last {
		head, err := loadRewardSnapshot(tx, target)
		if err != nil {
			return report, err
		}
		if !equalRewardImage(head.RewardImage, image) {
			return report, ErrRewardCorrupt
		}
	}
	c := tx.Bucket(rewardControlBucket)
	if report.JournalEntries != binary.BigEndian.Uint64(c.Get(rewardCountKey)) || report.JournalBytes != binary.BigEndian.Uint64(c.Get(rewardBytesKey)) {
		return report, ErrRewardCorrupt
	}
	if err := verifyTrial(tx); err != nil {
		return report, err
	}
	return report, nil
}

type rewardReadOnly struct {
	*bolt.DB
	directory string
}

func (r *rewardReadOnly) Close() error {
	err := r.DB.Close()
	// Only exact files in our newly-created private directory are removed.
	if e := os.Remove(filepath.Join(r.directory, "snapshot.db")); err == nil {
		err = e
	}
	if e := os.Remove(r.directory); err == nil {
		err = e
	}
	return err
}

func openRewardReadOnly(path string) (*rewardReadOnly, error) {
	if path == "" {
		return nil, errors.New("explicit database source required")
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return nil, errors.New("database source must be an existing nonempty regular file")
	}
	source, err := os.Open(path) // Never open the source database writable.
	if err != nil {
		return nil, err
	}
	defer source.Close()
	unlock, err := lockRewardSource(path, source)
	if err != nil {
		return nil, err
	}
	defer unlock()
	directory, err := os.MkdirTemp("", "ddda-reward-read-")
	if err != nil {
		return nil, err
	}
	scratch := filepath.Join(directory, "snapshot.db")
	cleanup := func() { _ = os.Remove(scratch); _ = os.Remove(directory) }
	copyFile, err := os.OpenFile(scratch, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		cleanup()
		return nil, err
	}
	// The source lock covers this entire copy. No original Bolt handle is opened:
	// pinned Bolt v1.3.1 leaks Windows read-only locks and cannot map some exact-
	// length Tx.WriteTo copies. Only this disposable scratch may be extended.
	n, err := io.Copy(copyFile, source)
	if stat, e := source.Stat(); err == nil {
		if e != nil {
			err = e
		} else if n != stat.Size() {
			err = errors.New("incomplete source snapshot")
		}
	}
	closeErr := copyFile.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		cleanup()
		return nil, err
	}
	database, err := bolt.Open(scratch, 0600, nil)
	if err != nil {
		cleanup()
		return nil, err
	}
	return &rewardReadOnly{DB: database, directory: directory}, nil
}

// VerifyDatabase never initializes buckets or repairs data. Use a trusted local
// copy; Bolt's page checker is not a sandbox for maliciously crafted files.
func VerifyDatabase(path string) (report RewardIntegrityReport, err error) {
	database, err := openRewardReadOnly(path)
	if err != nil {
		return report, err
	}
	defer func() {
		if closeErr := database.Close(); err == nil {
			err = closeErr
		}
	}()
	err = database.View(func(tx *bolt.Tx) error { report, err = verifyRewardTransaction(tx); return err })
	return report, err
}

func ReadRewardHistory(path string, q RewardHistoryQuery) (entries []RewardJournalEntry, err error) {
	database, err := openRewardReadOnly(path)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := database.Close(); err == nil {
			err = closeErr
		}
	}()
	err = database.View(func(tx *bolt.Tx) error { entries, err = rewardHistory(tx, q); return err })
	return entries, err
}

func copyRewardDatabase(database *bolt.DB, destination string) error {
	if destination == "" {
		return errors.New("explicit new destination required")
	}
	// O_EXCL refuses existing files, hard links and symlinks, including source.
	f, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	err = database.View(func(tx *bolt.Tx) error {
		// Do not run pinned Bolt's Tx.Check against a live writer: it reads the
		// shared freelist. Validate the completed snapshot copy instead.
		n, err := tx.WriteTo(f)
		if err == nil && n != tx.Size() {
			return errors.New("incomplete database copy")
		}
		return err
	})
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	} // Failed artifact is left for inspection; never success.
	_, err = VerifyDatabase(destination)
	return err
}

// BackupTo holds one read transaction through copy; concurrent
// writes may continue. Long copies pin old pages until the transaction ends.
func (db *boltDB) BackupTo(destination string) error {
	return copyRewardDatabase(db.innerDB, destination)
}

// BackupDatabase is the offline/read-only CLI equivalent. It cannot bypass the
// writer process's Bolt file lock; use BackupTo in-process for a live backup.
func BackupDatabase(source, destination string) (err error) {
	database, err := openRewardReadOnly(source)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := database.Close(); err == nil {
			err = closeErr
		}
	}()
	return copyRewardDatabase(database.DB, destination)
}

// RestoreDatabase copies a verified complete checkpoint to a NEW file. It never
// replays history or overlays a before-image on the current reward head.
func RestoreDatabase(source, destination string) error { return BackupDatabase(source, destination) }

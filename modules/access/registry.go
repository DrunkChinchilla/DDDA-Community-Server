package access

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
)

const TransportDirect = "operator-verified-direct-vpn"
const TransportGateway = "access-key-gateway"
const MaxEnrollmentFileBytes = 1 << 20

type Registry struct {
	Schema       int          `json:"schema"`
	Transport    string       `json:"transport"`
	Participants []Enrollment `json:"participants"`
}

func (r Registry) Validate() error {
	if r.Schema != 1 {
		return ErrUnknown
	}
	switch r.Transport {
	case TransportDirect:
		return ValidateEnrollments(r.Participants)
	case TransportGateway:
		return ValidateGatewayEnrollments(r.Participants)
	}
	return ErrUnknown
}
func ReadPrivateJSON(path string, limit int, v interface{}) error {
	f, err := openPrivateJSON(path)
	if err != nil {
		return errors.New("configuration unavailable")
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil || len(b) > limit {
		return errors.New("configuration exceeds limit")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil || d.Decode(new(interface{})) != io.EOF {
		return errors.New("invalid configuration")
	}
	return nil
}

// WritePrivateJSON publishes a bounded file. Callers must serialize edits
// and validate the metadata before publishing it.
func WritePrivateJSON(path string, value interface{}) error {
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil || len(raw)+1 > MaxEnrollmentFileBytes {
		return errors.New("configuration cannot be encoded within limit")
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".metadata-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if _, err = file.Write(append(raw, '\n')); err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return replacePrivateJSON(file.Name(), path)
}

func ReadRegistry(path string) (Registry, error) {
	var r Registry
	if err := ReadPrivateJSON(path, MaxEnrollmentFileBytes, &r); err != nil {
		return r, err
	}
	return r, r.Validate()
}

// publishGateway validates the entire candidate before changing membership.
// The caller holds the key manager lock while publishing both files.
func (d *Directory) publishGateway(r Registry, keys map[string]KeyRecord, community bool) error {
	if !d.gateway || r.Transport != TransportGateway {
		return ErrUnknown
	}
	next, err := NewGatewayDirectory(r.Participants)
	if err != nil {
		return err
	}
	for _, k := range keys {
		if next.byID[k.Participant] == nil {
			return ErrUnknown
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if !community && len(next.byID) != len(d.byID) {
		return ErrUnknown
	}
	for id, old := range d.byID {
		member := next.byID[id]
		if member == nil || !community && old.enrollment.Revoked && !member.enrollment.Revoked {
			return ErrUnknown
		}
		expected := old.enrollment
		expected.Revoked = member.enrollment.Revoked
		if expected != member.enrollment {
			return ErrUnknown
		}
	}
	if community {
		for _, e := range r.Participants {
			if ValidateProfileBinding(e.IDSource, e.GOGUserID, e.GalaxyUser) != nil {
				return ErrUnknown
			}
		}
	}
	for id, member := range next.byID {
		old := d.byID[id]
		if old == nil {
			continue
		}
		if old.enrollment.Revoked == member.enrollment.Revoked {
			next.byID[id], next.byGalaxy[member.id] = old, old
			continue
		}
		member.epoch = old.epoch + 1
		if !old.enrollment.Revoked {
			close(old.done)
		}
	}
	d.byID, d.byGalaxy = next.byID, next.byGalaxy
	return nil
}

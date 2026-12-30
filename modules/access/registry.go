package access

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"reflect"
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
	f, err := os.Open(path)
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
func ReadRegistry(path string) (Registry, error) {
	var r Registry
	if err := ReadPrivateJSON(path, MaxEnrollmentFileBytes, &r); err != nil {
		return r, err
	}
	return r, r.Validate()
}
func (d *Directory) SyncGateway(r Registry) error {
	if !d.gateway || r.Transport != TransportGateway || r.Validate() != nil {
		return ErrUnknown
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(r.Participants) != len(d.byID) {
		return ErrUnknown
	}
	for _, e := range r.Participants {
		m := d.byID[e.Participant]
		if m == nil {
			return ErrUnknown
		}
		old, next := m.enrollment, e
		old.Revoked = false
		next.Revoked = false
		if !reflect.DeepEqual(old, next) || m.enrollment.Revoked && !e.Revoked {
			return ErrUnknown
		}
	}
	for _, e := range r.Participants {
		m := d.byID[e.Participant]
		if e.Revoked && !m.enrollment.Revoked {
			m.enrollment.Revoked = true
			close(m.done)
		}
	}
	return nil
}

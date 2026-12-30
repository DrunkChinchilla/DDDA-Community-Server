// Package access separates transport enrollment from game-account claims and
// operation policy. No GOG ticket verifier or credential acquisition is provided.
package access

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
)

var (
	ErrUnknown         = errors.New("unknown participant")
	ErrRevoked         = errors.New("revoked participant")
	ErrClaimMismatch   = errors.New("claimed game identity does not match enrollment")
	ErrDenied          = errors.New("operation not authorized")
	ErrUnknownTarget   = fmt.Errorf("%w: unknown target", ErrDenied)
	ErrTargetRevoked   = fmt.Errorf("%w: target revoked", ErrDenied)
	ErrOperationDenied = fmt.Errorf("%w: unauthorized operation", ErrDenied)
	ErrInvalidTarget   = fmt.Errorf("%w: invalid target", ErrDenied)
)

type Evidence struct {
	RemoteAddr  net.Addr // Set only from the accepted socket; no forwarding fields.
	ClaimedUser string
	// Opaque, transient wire material for a future official verifier. Current VPN
	// provider ignores it; neither provider nor caller logs/persists these bytes.
	Proof          []byte
	DeclaredLength uint32
	ProofOffset    uint32
	AuthKind       byte
}

type Participant struct {
	ID           string
	GalaxyUserID uint64
	Method       string
	GOGVerified  bool
	epoch        uint64
	remote       netip.Addr
	done         <-chan struct{}
	credential   *KeySession
}

func (p Participant) Done() <-chan struct{} {
	if p.credential != nil {
		return p.credential.Done()
	}
	return p.done
}

type IdentityProvider interface {
	Authenticate(context.Context, Evidence) (Participant, error)
	Validate(context.Context, Participant) error
}

type Enrollment struct {
	Participant string `json:"participant"`
	VPNIP       string `json:"vpn_ip"`
	GalaxyUser  string `json:"galaxy_user"`
	Revoked     bool   `json:"revoked"`
	GOGUserID   string `json:"gog_user_id,omitempty"`
	IDSource    string `json:"id_source,omitempty"`
}

type member struct {
	enrollment Enrollment
	id         uint64
	ip         netip.Addr
	epoch      uint64
	done       chan struct{}
}

// Directory assumes an operator-verified direct VPN path with unique /32 or
// /128 peer source addresses. TCP IP alone is NOT cryptographic VPN/GOG proof.
type Directory struct {
	mu       sync.RWMutex
	byIP     map[netip.Addr]*member
	byID     map[string]*member
	byGalaxy map[uint64]*member
	gateway  bool
}

func NewDirectory(enrollments []Enrollment) (*Directory, error) {
	return newDirectory(enrollments, 2)
}

// ValidateEnrollments also accepts an incomplete offline registry during setup.
// Starting the closed or experimental server still requires at least two peers.
func ValidateEnrollments(enrollments []Enrollment) error {
	_, err := newDirectory(enrollments, 0)
	return err
}

func newDirectory(enrollments []Enrollment, minimum int) (*Directory, error) {
	return buildDirectory(enrollments, minimum, false)
}
func NewGatewayDirectory(enrollments []Enrollment) (*Directory, error) {
	return buildDirectory(enrollments, 1, true)
}
func ValidateGatewayEnrollments(enrollments []Enrollment) error {
	_, err := buildDirectory(enrollments, 0, true)
	return err
}
func (d *Directory) IsGateway() bool { return d.gateway }

func buildDirectory(enrollments []Enrollment, minimum int, gateway bool) (*Directory, error) {
	if len(enrollments) < minimum || !gateway && len(enrollments) > 10 {
		return nil, errors.New("invalid enrolled participant count")
	}
	d := &Directory{byIP: map[netip.Addr]*member{}, byID: map[string]*member{}, byGalaxy: map[uint64]*member{}, gateway: gateway}
	for _, e := range enrollments {
		if e.GOGUserID != "" || e.IDSource != "" {
			if err := ValidateProfileBinding(e.IDSource, e.GOGUserID, e.GalaxyUser); err != nil {
				return nil, err
			}
		}
		if len(e.Participant) < 1 || len(e.Participant) > 64 {
			return nil, errors.New("invalid participant label")
		}
		for _, c := range e.Participant {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return nil, errors.New("invalid participant label")
			}
		}
		ip, err := netip.ParseAddr(e.VPNIP)
		if (!gateway || e.VPNIP != "") && (err != nil || ip.Zone() != "") {
			return nil, errors.New("invalid peer address")
		}
		ip = ip.Unmap()
		if (!gateway || e.VPNIP != "") && !ip.IsPrivate() && !ip.IsLoopback() {
			return nil, errors.New("peer must have an exact private or synthetic loopback address")
		}
		id, err := strconv.ParseUint(e.GalaxyUser, 16, 64)
		if err != nil || id == 0 {
			return nil, errors.New("invalid enrolled Galaxy ID")
		}
		if (!gateway && d.byIP[ip] != nil) || d.byID[e.Participant] != nil || d.byGalaxy[id] != nil {
			return nil, errors.New("duplicate identity enrollment")
		}
		m := &member{enrollment: e, id: id, ip: ip, epoch: 1, done: make(chan struct{})}
		if e.Revoked {
			close(m.done)
		}
		d.byIP[ip], d.byID[e.Participant], d.byGalaxy[id] = m, m, m
	}
	return d, nil
}

func (d *Directory) Authenticate(ctx context.Context, e Evidence) (Participant, error) {
	if d.gateway {
		return Participant{}, ErrUnknown
	} // A socket IP/claim cannot create a gateway identity.
	if err := ctx.Err(); err != nil {
		return Participant{}, err
	}
	if e.RemoteAddr == nil {
		return Participant{}, ErrUnknown
	}
	host, _, err := net.SplitHostPort(e.RemoteAddr.String())
	if err != nil {
		return Participant{}, ErrUnknown
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return Participant{}, ErrUnknown
	}
	ip = ip.Unmap()
	d.mu.RLock()
	defer d.mu.RUnlock()
	m := d.byIP[ip]
	if m == nil {
		return Participant{}, ErrUnknown
	}
	if m.enrollment.Revoked {
		return Participant{}, ErrRevoked
	}
	id, err := strconv.ParseUint(e.ClaimedUser, 16, 64)
	if err != nil || id != m.id {
		return Participant{}, ErrClaimMismatch
	}
	return Participant{ID: m.enrollment.Participant, GalaxyUserID: m.id, Method: "operator_enrolled_direct_vpn", GOGVerified: false, epoch: m.epoch, remote: ip, done: m.done}, nil
}

func (d *Directory) Validate(ctx context.Context, p Participant) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if d.gateway && (p.credential == nil || p.credential.Validate(ctx) != nil) {
		return ErrRevoked
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	m := d.byID[p.ID]
	if m == nil || m.id != p.GalaxyUserID || m.ip != p.remote || m.epoch != p.epoch {
		return ErrUnknown
	}
	if m.enrollment.Revoked {
		return ErrRevoked
	}
	return nil
}

func (d *Directory) Revoke(id string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	m := d.byID[id]
	if m == nil {
		return ErrUnknown
	}
	if !m.enrollment.Revoked {
		m.enrollment.Revoked = true
		close(m.done)
	}
	return nil
}

func (d *Directory) AllowsTarget(target uint64) bool {
	return d.TargetState(target) == TargetEnrolled
}

const (
	TargetUnknown  = "unknown"
	TargetEnrolled = "enrolled"
	TargetRevoked  = "revoked"
)

// Membership is distinct from permission: revoked members are never unknown.
func (d *Directory) TargetState(target uint64) string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	m := d.byGalaxy[target]
	if m == nil {
		return TargetUnknown
	}
	if m.enrollment.Revoked {
		return TargetRevoked
	}
	return TargetEnrolled
}

func (d *Directory) ProfileBound(target uint64) bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	m := d.byGalaxy[target]
	return m != nil && !m.enrollment.Revoked && m.enrollment.GOGUserID != "" && ValidateProfileBinding(m.enrollment.IDSource, m.enrollment.GOGUserID, m.enrollment.GalaxyUser) == nil
}

type Operation string

const (
	ReadArea       Operation = "read_area"
	QueueArea      Operation = "queue_unknown_area"
	WriteArea      Operation = "write_area"
	ReadCommon     Operation = "read_common"
	WriteCommon    Operation = "write_common"
	Disconnect     Operation = "disconnect"
	Administrative Operation = "administrative"
)

type Policy interface {
	Authorize(context.Context, Participant, Operation, uint64) error
}

// CommunityPolicy only broadens area operations. The database validates the delta.
type CommunityPolicy struct{ Directory *Directory }

func (p CommunityPolicy) Authorize(ctx context.Context, who Participant, op Operation, target uint64) error {
	if p.Directory == nil || !p.Directory.IsGateway() {
		return ErrDenied
	}
	if op == QueueArea {
		if err := p.Directory.Validate(ctx, who); err != nil {
			return err
		}
		if target>>56 != 2 || target == galaxyUserType || target == who.GalaxyUserID || p.Directory.TargetState(target) != TargetUnknown || !p.Directory.ProfileBound(who.GalaxyUserID) {
			return ErrOperationDenied
		}
		return nil
	}
	if op == WriteArea {
		if !p.Directory.ProfileBound(who.GalaxyUserID) || !p.Directory.ProfileBound(target) {
			return ErrOperationDenied
		}
		op = ReadArea
	}
	return (ReadOnlyGroupPolicy{Directory: p.Directory}).Authorize(ctx, who, op, target)
}

// ReadOnlyGroupPolicy is the only closed policy shipped. Send/consume admission
// is unproven; a research analyzer must not be used as a production policy.
type ReadOnlyGroupPolicy struct{ Directory *Directory }

func (p ReadOnlyGroupPolicy) Authorize(ctx context.Context, who Participant, op Operation, target uint64) error {
	if p.Directory == nil {
		return ErrDenied
	}
	if err := p.Directory.Validate(ctx, who); err != nil {
		return err
	}
	switch op {
	case ReadArea:
		switch p.Directory.TargetState(target) {
		case TargetEnrolled:
			return nil
		case TargetRevoked:
			return ErrTargetRevoked
		}
		return ErrUnknownTarget
	case ReadCommon, Disconnect:
		return nil
	}
	return ErrOperationDenied
}

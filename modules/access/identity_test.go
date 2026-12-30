package access

import (
	"context"
	"errors"
	"net"
	"testing"
)

func testDirectory(t *testing.T) *Directory {
	t.Helper()
	d, err := NewDirectory([]Enrollment{{Participant: "lab-a", VPNIP: "127.0.0.1", GalaxyUser: "1111"}, {Participant: "lab-b", VPNIP: "127.0.0.2", GalaxyUser: "2222"}})
	if err != nil {
		t.Fatal(err)
	}
	return d
}
func evidence(ip, claim string) Evidence {
	return Evidence{RemoteAddr: &net.TCPAddr{IP: net.ParseIP(ip), Port: 12345}, ClaimedUser: claim, Proof: []byte("synthetic-opaque-proof")}
}

func TestIdentityEnrollmentClaimAndRevocation(t *testing.T) {
	d := testDirectory(t)
	ctx := context.Background()
	p, err := d.Authenticate(ctx, evidence("127.0.0.1", "1111"))
	if err != nil || p.GOGVerified || p.Method != "operator_enrolled_direct_vpn" {
		t.Fatal("wrong authentication claim", err)
	}
	for _, e := range []Evidence{evidence("127.0.0.3", "1111"), {ClaimedUser: "1111"}} {
		if _, err := d.Authenticate(ctx, e); !errors.Is(err, ErrUnknown) {
			t.Fatal(err)
		}
	}
	if _, err := d.Authenticate(ctx, evidence("127.0.0.1", "2222")); !errors.Is(err, ErrClaimMismatch) {
		t.Fatal(err)
	}
	if err := d.Revoke("lab-a"); err != nil {
		t.Fatal(err)
	}
	if err := d.Revoke("lab-a"); err != nil {
		t.Fatal("revoke not idempotent")
	}
	select {
	case <-p.Done():
	default:
		t.Fatal("session not cancelled")
	}
	if err := d.Validate(ctx, p); !errors.Is(err, ErrRevoked) {
		t.Fatal(err)
	}
	if _, err := d.Authenticate(ctx, evidence("127.0.0.1", "1111")); !errors.Is(err, ErrRevoked) {
		t.Fatal(err)
	}
	if _, err := d.Authenticate(ctx, evidence("127.0.0.2", "2222")); err != nil {
		t.Fatal("revoked unrelated participant", err)
	}
}

func TestIdentityMultipleConnectionsCannotChangeBinding(t *testing.T) {
	d := testDirectory(t)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		e := evidence("127.0.0.1", "1111")
		e.RemoteAddr.(*net.TCPAddr).Port += i
		p, err := d.Authenticate(ctx, e)
		if err != nil || d.Validate(ctx, p) != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.Authenticate(ctx, evidence("127.0.0.1", "2222")); !errors.Is(err, ErrClaimMismatch) {
		t.Fatal("port/second connection changed identity")
	}
	if _, err := d.Authenticate(ctx, evidence("127.0.0.9", "1111")); !errors.Is(err, ErrUnknown) {
		t.Fatal("untrusted proxy source admitted")
	}
}

func TestReadOnlyGroupPolicySeparatesIdentityAndRights(t *testing.T) {
	d := testDirectory(t)
	ctx := context.Background()
	p, err := d.Authenticate(ctx, evidence("127.0.0.1", "1111"))
	if err != nil {
		t.Fatal(err)
	}
	policy := ReadOnlyGroupPolicy{Directory: d}
	for _, target := range []uint64{0x1111, 0x2222} {
		if err := policy.Authorize(ctx, p, ReadArea, target); err != nil {
			t.Fatal("legitimate cross-target read denied", err)
		}
	}
	for _, op := range []Operation{WriteArea, WriteCommon, Administrative} {
		if err := policy.Authorize(ctx, p, op, 0x2222); !errors.Is(err, ErrDenied) {
			t.Fatal("transport identity granted write", err)
		}
	}
	if err := policy.Authorize(ctx, p, ReadArea, 0x3333); !errors.Is(err, ErrDenied) {
		t.Fatal("outside group read allowed")
	}
	d.Revoke("lab-b")
	if err := policy.Authorize(ctx, p, ReadArea, 0x2222); !errors.Is(err, ErrDenied) {
		t.Fatal("revoked target accessible")
	}
}

func TestIdentityConfigurationAndBindRefuseUnsafeValues(t *testing.T) {
	for _, peers := range [][]Enrollment{{}, {{Participant: "a", VPNIP: "127.0.0.1", GalaxyUser: "1"}, {Participant: "b", VPNIP: "127.0.0.1", GalaxyUser: "2"}}, {{Participant: "a", VPNIP: "127.0.0.1", GalaxyUser: "1"}, {Participant: "b", VPNIP: "127.0.0.2", GalaxyUser: "1"}}, {{Participant: "a\n", VPNIP: "127.0.0.1", GalaxyUser: "1"}, {Participant: "b", VPNIP: "127.0.0.2", GalaxyUser: "2"}}} {
		if _, err := NewDirectory(peers); err == nil {
			t.Fatal("unsafe enrollment accepted")
		}
	}
	for _, setting := range []struct {
		mode Mode
		ip   string
	}{{Local, "0.0.0.0"}, {Local, "10.77.0.1"}, {Closed, "8.8.8.8"}, {Production, "127.0.0.1"}, {Closed, "::"}, {Local, "localhost"}} {
		if ValidateBind(setting.mode, setting.ip) == nil {
			t.Fatal("unsafe bind accepted", setting)
		}
	}
	if ValidateBind(Closed, "10.77.0.1") != nil || ValidateBind(Local, "::1") != nil {
		t.Fatal("valid explicit bind rejected")
	}
	if ValidateVPNInterface("10.77.0.1", "", false) == nil {
		t.Fatal("private IP mistaken for verified VPN")
	}
}

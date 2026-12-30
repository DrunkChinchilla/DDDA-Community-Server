package access

import (
	"context"
	"net"
	"testing"
)

func TestProfileIDExactDecimalHexAndPrecision(t *testing.T) {
	for _, tc := range []struct{ decimal, real, wire string }{
		{"48357699088709787", "00ABCD123456789B", "02ABCD123456789B"},
		{"9007199254740993", "0020000000000001", "0220000000000001"},
		{"72057594037927935", "00FFFFFFFFFFFFFF", "02FFFFFFFFFFFFFF"},
		{"1", "0000000000000001", "0200000000000001"},
	} {
		id, err := ConvertProfileID(tc.decimal)
		if err != nil || id.GOGDecimal != tc.decimal || id.GOGHex != tc.real || id.ExpectedWireHex != tc.wire {
			t.Fatal(tc, id, err)
		}
	}
}
func TestProfileIDRejectsAmbiguousAndUint64Boundaries(t *testing.T) {
	for _, s := range []string{"", "0", "01", "+1", "-1", " 1", "1 ", "1.0", "1e3", "９", "72057594037927936", "18446744073709551615", "18446744073709551616", "144115188075855873"} {
		if _, err := ConvertProfileID(s); err == nil {
			t.Fatal("ambiguous/typed/out-of-range profile ID accepted", s)
		}
	}
}
func TestProfileUserIsDistinctFromCurrentUserAndTypedIDs(t *testing.T) {
	if ValidateProfileBinding(ProfileUserSource, "1", "0200000000000001") != nil {
		t.Fatal("valid profile binding")
	}
	for _, tc := range []struct{ source, decimal, wire string }{
		{"currentUser", "1", "0200000000000001"}, {"", "1", "0200000000000001"}, {ProfileUserSource, "2", "0200000000000001"},
		{ProfileUserSource, "1", "0100000000000001"}, {ProfileUserSource, "1", "0300000000000001"}, {ProfileUserSource, "1", "0000000000000001"}, {ProfileUserSource, "1", "0200000000000000"}, {ProfileUserSource, "1", "200000000000001"}, {ProfileUserSource, "1", "00200000000000001"},
	} {
		if ValidateProfileBinding(tc.source, tc.decimal, tc.wire) == nil {
			t.Fatal("incompatible binding accepted", tc)
		}
	}
}
func TestProfileEnrollmentMatchesClaimButNeverGOGVerifies(t *testing.T) {
	peers := []Enrollment{{Participant: "a", VPNIP: "127.0.0.1", GalaxyUser: "0200000000000001", GOGUserID: "1", IDSource: ProfileUserSource}, {Participant: "b", VPNIP: "127.0.0.2", GalaxyUser: "0200000000000002", GOGUserID: "2", IDSource: ProfileUserSource}}
	d, err := NewDirectory(peers)
	if err != nil {
		t.Fatal(err)
	}
	e := Evidence{RemoteAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 1234}, ClaimedUser: "0200000000000001"}
	p, err := d.Authenticate(context.Background(), e)
	if err != nil || p.GOGVerified || !d.ProfileBound(p.GalaxyUserID) {
		t.Fatal(p, err)
	}
	e.ClaimedUser = "0000000000000001"
	if _, err = d.Authenticate(context.Background(), e); err == nil {
		t.Fatal("wire claim was silently converted")
	}
	if err = d.Revoke("a"); err != nil {
		t.Fatal(err)
	}
	if d.Validate(context.Background(), p) == nil || d.ProfileBound(p.GalaxyUserID) {
		t.Fatal("revoked profile binding admitted")
	}
}

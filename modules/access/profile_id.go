package access

import (
	"errors"
	"fmt"
	"strconv"
)

const ProfileUserSource = "profileUser"
const galaxyUserType uint64 = 2 << 56

// ProfileID preserves the website's decimal string separately from the expected
// typed wire value. This conversion is not GOG authentication or a DDDA proof.
type ProfileID struct {
	GOGDecimal      string `json:"gog_user_id"`
	GOGHex          string `json:"gog_hex"`
	ExpectedWireHex string `json:"expected_wire_id"`
	Mapping         string `json:"mapping"`
}

func ConvertProfileID(decimal string) (ProfileID, error) {
	var result ProfileID
	if decimal == "" {
		return result, errors.New("decimal profile ID required")
	}
	for _, c := range decimal {
		if c < '0' || c > '9' {
			return result, errors.New("profile ID must be an exact decimal string")
		}
	}
	real, err := strconv.ParseUint(decimal, 10, 64)
	if err != nil || real == 0 || real>>56 != 0 || strconv.FormatUint(real, 10) != decimal {
		return result, errors.New("nonzero untyped canonical 56-bit profile ID required")
	}
	return ProfileID{decimal, fmt.Sprintf("%016X", real), fmt.Sprintf("%016X", real|galaxyUserType), "sdk-user-type-v1_ddda-second-account-unconfirmed"}, nil
}

func ValidateProfileBinding(source, decimal, wireHex string) error {
	if source != ProfileUserSource {
		return errors.New("use viewed profileUser, never currentUser")
	}
	converted, err := ConvertProfileID(decimal)
	if err != nil {
		return err
	}
	if len(wireHex) != 16 {
		return errors.New("expected wire ID must contain exactly 16 hexadecimal digits")
	}
	wire, err := strconv.ParseUint(wireHex, 16, 64)
	if err != nil || wire>>56 != 2 || wire&((uint64(1)<<56)-1) == 0 || fmt.Sprintf("%016X", wire) != converted.ExpectedWireHex {
		return errors.New("unsupported typed ID or profile/wire mismatch")
	}
	return nil
}

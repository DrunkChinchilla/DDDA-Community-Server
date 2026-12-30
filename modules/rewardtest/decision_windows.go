package rewardtest

import (
	"errors"
	"golang.org/x/sys/windows"
)

func decisionSharingViolation(err error) bool {
	return errors.Is(err, windows.ERROR_SHARING_VIOLATION)
}

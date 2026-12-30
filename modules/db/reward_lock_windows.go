//go:build windows

package db

import (
	"os"
	"time"

	"golang.org/x/sys/windows"
)

// Match the pinned Bolt Windows .lock convention. Closing our own handle always
// releases its shared lock. Keep the path: removing a shared lock file could split
// cooperating readers/writers onto different lock objects.
func lockRewardSource(path string, _ *os.File) (func(), error) {
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDONLY, 0600)
	if err != nil {
		return nil, err
	}
	var overlapped windows.Overlapped
	deadline := time.Now().Add(time.Second)
	for {
		err = windows.LockFileEx(windows.Handle(lock.Fd()), windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &overlapped)
		if err == nil {
			return func() { _ = windows.UnlockFileEx(windows.Handle(lock.Fd()), 0, 1, 0, &overlapped); _ = lock.Close() }, nil
		}
		if err != windows.ERROR_LOCK_VIOLATION || time.Now().After(deadline) {
			_ = lock.Close()
			return nil, err
		}
		time.Sleep(20 * time.Millisecond)
	}
}

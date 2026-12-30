//go:build !windows

package db

import (
	"os"
	"syscall"
	"time"
)

func lockRewardSource(_ string, source *os.File) (func(), error) {
	deadline := time.Now().Add(time.Second)
	for {
		err := syscall.Flock(int(source.Fd()), syscall.LOCK_SH|syscall.LOCK_NB)
		if err == nil {
			return func() { _ = syscall.Flock(int(source.Fd()), syscall.LOCK_UN) }, nil
		}
		if (err != syscall.EWOULDBLOCK && err != syscall.EAGAIN) || time.Now().After(deadline) {
			return nil, err
		}
		time.Sleep(20 * time.Millisecond)
	}
}

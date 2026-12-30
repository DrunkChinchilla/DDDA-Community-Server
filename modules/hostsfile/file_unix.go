//go:build !windows

package hostsfile

import (
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"syscall"
)

func secureMetadata(f *os.File) error { return f.Chmod(0600) }

func OpenLocked(path string) (Locked, error) {
	f, e := openSpecial(path, false)
	if e != nil {
		return nil, e
	}
	return f, nil
}
func (f *lockedFile) identity() string {
	a, e := f.file.Stat()
	if e != nil {
		return ""
	}
	st := a.Sys().(*syscall.Stat_t)
	if st.Nlink != 1 {
		return ""
	}
	return fmt.Sprintf("%x-%x", st.Dev, st.Ino)
}
func (f *lockedFile) removeOwned() error {
	a, e := f.file.Stat()
	b, err := os.Lstat(f.file.Name())
	if e != nil || err != nil || !os.SameFile(a, b) {
		return ErrRecovery
	}
	return os.Remove(f.file.Name())
}
func openSpecial(path string, create bool) (*lockedFile, error) {
	flags := os.O_RDWR | unix.O_NOFOLLOW
	if create {
		flags |= os.O_CREATE | os.O_EXCL
	}
	f, e := os.OpenFile(path, flags, 0644)
	if e != nil {
		return nil, e
	}
	if e = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); e != nil {
		f.Close()
		return nil, e
	}
	return &lockedFile{file: f, unlock: func() { _ = unix.Flock(int(f.Fd()), unix.LOCK_UN) }}, nil
}

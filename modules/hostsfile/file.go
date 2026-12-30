package hostsfile

import (
	"io"
	"os"
)

type lockedFile struct {
	file   *os.File
	unlock func()
}

func (f *lockedFile) Read() ([]byte, error) {
	if _, e := f.file.Seek(0, 0); e != nil {
		return nil, e
	}
	b, e := io.ReadAll(io.LimitReader(f.file, maxHosts+513))
	if len(b) > maxHosts+512 {
		return nil, ErrRecovery
	}
	return b, e
}
func (f *lockedFile) Write(b []byte) error {
	if len(b) > maxHosts+512 {
		return ErrRecovery
	}
	n, e := f.file.WriteAt(b, 0)
	if e != nil {
		return e
	}
	if n != len(b) {
		return io.ErrShortWrite
	}
	if e = f.file.Truncate(int64(n)); e != nil {
		return e
	}
	return f.file.Sync()
}
func (f *lockedFile) Close() error {
	if f.unlock != nil {
		f.unlock()
	}
	return f.file.Close()
}

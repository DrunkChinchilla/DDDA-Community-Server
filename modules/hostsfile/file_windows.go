//go:build windows

package hostsfile

import (
	"fmt"
	"golang.org/x/sys/windows"
	"os"
)

func secureMetadata(f *os.File) error {
	u, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		return e
	}
	sd, e := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + u.User.Sid.String() + ")(A;;0x80;;;WD)")
	if e != nil {
		return e
	}
	dacl, _, e := sd.DACL()
	if e != nil {
		return e
	}
	return windows.SetNamedSecurityInfo(f.Name(), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

func OpenLocked(path string) (Locked, error) {
	f, e := openWin(path, windows.OPEN_EXISTING, 0)
	if e != nil {
		return nil, e
	}
	return f, nil
}
func openSpecial(path string, create bool) (*lockedFile, error) {
	if create {
		return openWin(path, windows.CREATE_NEW, windows.DELETE)
	}
	return openWin(path, windows.OPEN_EXISTING, windows.DELETE)
}
func (f *lockedFile) identity() string {
	var a windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(windows.Handle(f.file.Fd()), &a) != nil || a.NumberOfLinks != 1 {
		return ""
	}
	return fmt.Sprintf("%x-%x-%x-%x", a.VolumeSerialNumber, a.FileIndexHigh, a.FileIndexLow, a.CreationTime.Nanoseconds())
}
func (f *lockedFile) removeOwned() error {
	del := byte(1)
	return windows.SetFileInformationByHandle(windows.Handle(f.file.Fd()), windows.FileDispositionInfo, &del, 1)
}
func openWin(path string, disp, extra uint32) (*lockedFile, error) {
	p, e := windows.UTF16PtrFromString(path)
	if e != nil {
		return nil, e
	}
	h, e := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE|extra, windows.FILE_SHARE_READ, nil, disp, windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(h), path)
	var attributes windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &attributes) != nil || attributes.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		f.Close()
		return nil, ErrRecovery
	}
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() {
		f.Close()
		return nil, ErrRecovery
	}
	var over windows.Overlapped
	if e = windows.LockFileEx(h, windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 0xffffffff, 0, &over); e != nil {
		f.Close()
		return nil, e
	}
	return &lockedFile{file: f, unlock: func() { _ = windows.UnlockFileEx(h, 0, 0xffffffff, 0, &over) }}, nil
}

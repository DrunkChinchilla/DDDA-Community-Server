//go:build windows

package connectorui

import (
	"context"
	"errors"
	"fmt"
	"github.com/atvaark/dragons-dogma-server/modules/hostsfile"
	"golang.org/x/sys/windows"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"unsafe"
)

func systemManager() (hostsfile.Manager, error) {
	dir, e := windows.GetWindowsDirectory()
	if e != nil {
		return hostsfile.Manager{}, e
	}
	path := filepath.Join(dir, "System32", "drivers", "etc", "hosts")
	return hostsfile.Manager{Path: path, Journal: path + ".ddda-connector-state.json", Backup: path + ".ddda-connector-backup.json", OwnerAlive: ownerAlive}, nil
}
func processOwner(pid uint32) (hostsfile.Owner, error) {
	h, e := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if e != nil {
		return hostsfile.Owner{}, e
	}
	defer windows.CloseHandle(h)
	var created, exit, kernel, user windows.Filetime
	if e = windows.GetProcessTimes(h, &created, &exit, &kernel, &user); e != nil {
		return hostsfile.Owner{}, e
	}
	return hostsfile.Owner{PID: pid, Created: uint64(created.HighDateTime)<<32 | uint64(created.LowDateTime)}, nil
}
func ownerAlive(o hostsfile.Owner) bool {
	current, e := processOwner(o.PID)
	if e != nil {
		return !errors.Is(e, windows.ERROR_INVALID_PARAMETER)
	}
	h, e := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, o.PID)
	if e != nil {
		return true
	}
	defer windows.CloseHandle(h)
	var code uint32
	if windows.GetExitCodeProcess(h, &code) != nil {
		return true
	}
	return code == 259 && current.Created == o.Created
}

type shellInfo struct {
	Size, Mask                        uint32
	Window                            uintptr
	Verb, File, Parameters, Directory *uint16
	Show                              int32
	Instance                          uintptr
	IDList                            uintptr
	Class                             *uint16
	ClassKey                          uintptr
	HotKey                            uint32
	Icon, Process                     uintptr
}

var shellExecute = windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteExW")
var dnsFlush = windows.NewLazySystemDLL("dnsapi.dll").NewProc("DnsFlushResolverCache")

type systemRedirector struct{ owner hostsfile.Owner }

func (r systemRedirector) Apply(ctx context.Context, lease string) error {
	return runElevated(ctx, "apply", lease, r.owner)
}
func (r systemRedirector) Restore(ctx context.Context, lease string) error {
	m, e := systemManager()
	if e != nil {
		return e
	}
	if _, e = os.Stat(m.Journal); os.IsNotExist(e) {
		return nil
	}
	return runElevated(ctx, "restore", lease, r.owner)
}
func runElevated(ctx context.Context, op, lease string, owner hostsfile.Owner) error {
	exe, e := os.Executable()
	if e != nil {
		return errors.New("hosts helper unavailable")
	}
	args := []string{"--hosts-action", op, "--lease", lease, "--owner-pid", strconv.FormatUint(uint64(owner.PID), 10), "--owner-created", strconv.FormatUint(owner.Created, 10)}
	quoted := ""
	for _, arg := range args {
		if quoted != "" {
			quoted += " "
		}
		quoted += syscall.EscapeArg(arg)
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(exe)
	params, _ := windows.UTF16PtrFromString(quoted)
	info := shellInfo{Mask: 0x40, Verb: verb, File: file, Parameters: params, Show: 0}
	info.Size = uint32(unsafe.Sizeof(info))
	ok, _, _ := shellExecute.Call(uintptr(unsafe.Pointer(&info)))
	if ok == 0 {
		return errors.New("hosts change/recovery requires consent and elevation")
	}
	defer windows.CloseHandle(windows.Handle(info.Process))
	cancelled := false
	for {
		result, e := windows.WaitForSingleObject(windows.Handle(info.Process), 100)
		if e != nil {
			return errors.New("hosts helper failed")
		}
		if result == windows.WAIT_OBJECT_0 {
			var code uint32
			if windows.GetExitCodeProcess(windows.Handle(info.Process), &code) != nil || code != 0 {
				return errors.New("hosts conflict, denied permission or recovery required")
			}
			if cancelled {
				return context.Canceled
			}
			return nil
		}
		select {
		case <-ctx.Done():
			cancelled = true // Never detach a helper that could modify hosts later.
		default:
		}
	}
}
func helper(args []string) int {
	values := map[string]string{}
	if len(args)%2 != 0 {
		return 2
	}
	for i := 0; i < len(args); i += 2 {
		if _, exists := values[args[i]]; exists {
			return 2
		}
		switch args[i] {
		case "--hosts-action", "--lease", "--owner-pid", "--owner-created":
			values[args[i]] = args[i+1]
		default:
			return 2
		}
	}
	m, e := systemManager()
	if e != nil {
		return 2
	}
	pid, pe := strconv.ParseUint(values["--owner-pid"], 10, 32)
	created, ce := strconv.ParseUint(values["--owner-created"], 10, 64)
	if pe != nil || ce != nil || pid == 0 {
		return 2
	}
	lease := values["--lease"]
	switch values["--hosts-action"] {
	case "apply":
		if message(0, "Allow this one change?\r\n\r\ngame-server-dd.gog.com -> 127.0.0.1\r\n\r\nIf hosts is missing, create it temporarily. Only the connector-owned entry will be restored on disconnect. A crash may require recovery on the next launch. No other GOG services are redirected.", connectorTitle+" hosts consent", 0x24) != 6 {
			return 3
		}
		e = m.Apply(lease, hostsfile.Owner{PID: uint32(pid), Created: created})
	case "restore":
		e = m.Restore(lease)
	case "recover":
		if message(0, "Recover only "+connectorTitle+"-owned redirection? Unrelated hosts entries will be preserved.", connectorTitle+" recovery", 0x24) != 6 {
			return 3
		}
		e = m.RecoverOwned(hostsfile.Owner{PID: uint32(pid), Created: created})
	default:
		return 2
	}
	if e != nil {
		_ = fmt.Sprint(e)
		return 4
	}
	dnsFlush.Call()
	return 0
}

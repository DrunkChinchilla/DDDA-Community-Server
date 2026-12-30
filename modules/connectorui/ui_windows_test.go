//go:build windows

package connectorui

import (
	"runtime"
	"testing"
)

func TestNativeWindowsControlsMaskKeyAndHandleConnect(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	calls := 0
	a := &app{testConnect: func() { calls++ }}
	if e := createWindow(a, false); e != nil {
		t.Skip("native desktop unavailable in this sandbox: " + e.Error())
	}
	defer func() { destroy.Call(a.window); activeApp = nil }()
	mask, _, _ := send.Call(a.key, 0xD2, 0, 0)
	if mask == 0 {
		t.Fatal("Access Key edit is not password masked")
	}
	text(a.key, "synthetic-not-an-access-key")
	if readText(a.key, 128) != "synthetic-not-an-access-key" {
		t.Fatal("input control unavailable")
	}
	send.Call(a.window, 0x111, 101, 0)
	if calls != 1 {
		t.Fatal("Connect button not dispatched")
	}
	text(a.key, "")
	send.Call(a.key, 0xCD, 0, 0)
	if readText(a.key, 128) != "" {
		t.Fatal("key edit not cleared")
	}
	if a.disconnect == 0 || a.status == 0 || a.gateway == 0 || a.recover == 0 {
		t.Fatal("required controls missing")
	}
}

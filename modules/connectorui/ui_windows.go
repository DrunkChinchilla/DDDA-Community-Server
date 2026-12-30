//go:build windows

// Package connectorui uses native Win32 controls; it has no browser/admin panel,
// installer, key persistence or system root certificate installation.
package connectorui

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"github.com/atvaark/dragons-dogma-server/modules/access"
	"github.com/atvaark/dragons-dogma-server/modules/connector"
	"github.com/atvaark/dragons-dogma-server/modules/tunnel"
	"golang.org/x/sys/windows"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
	"unsafe"
)

const connectorTitle = "DDDA Community Connector"

var user = windows.NewLazySystemDLL("user32.dll")
var create = user.NewProc("CreateWindowExW")
var send = user.NewProc("SendMessageW")
var setText = user.NewProc("SetWindowTextW")
var getText = user.NewProc("GetWindowTextW")
var post = user.NewProc("PostMessageW")
var enable = user.NewProc("EnableWindow")
var destroy = user.NewProc("DestroyWindow")
var defProc = user.NewProc("DefWindowProcW")
var activeApp *app

type point struct{ X, Y int32 }
type winMessage struct {
	Window         uintptr
	Message        uint32
	WParam, LParam uintptr
	Time           uint32
	Point          point
	Private        uint32
}
type windowClass struct {
	Size, Style                        uint32
	Procedure                          uintptr
	ClassExtra, WindowExtra            int32
	Instance, Icon, Cursor, Background uintptr
	MenuName, ClassName                *uint16
	SmallIcon                          uintptr
}
type app struct {
	mu                                                                      sync.Mutex
	window, gateway, key, status, connect, disconnect, recover, diagnostics uintptr
	cfg                                                                     tunnel.ClientConfig
	engine                                                                  *connector.Engine
	cancel                                                                  context.CancelFunc
	lease, statusText                                                       string
	busy, wantClose, logging                                                bool
	testConnect                                                             func()
	ownerID                                                                 uint32
}

func utf(s string) *uint16     { p, _ := windows.UTF16PtrFromString(s); return p }
func text(h uintptr, s string) { setText.Call(h, uintptr(unsafe.Pointer(utf(s)))) }
func readText(h uintptr, limit int) string {
	b := make([]uint16, limit+1)
	n, _, _ := getText.Call(h, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
	return windows.UTF16ToString(b[:int(n)])
}
func message(h uintptr, body, title string, flags uintptr) uintptr {
	r, _, _ := user.NewProc("MessageBoxW").Call(h, uintptr(unsafe.Pointer(utf(body))), uintptr(unsafe.Pointer(utf(title))), flags)
	return r
}
func (a *app) emit(s string) {
	a.mu.Lock()
	a.statusText = s
	logging := a.logging
	a.mu.Unlock()
	if logging {
		safeLog(s)
	}
	post.Call(a.window, 0x8001, 0, 0)
}
func safeLog(s string) {
	dir, e := os.UserCacheDir()
	if e != nil {
		return
	}
	dir = filepath.Join(dir, "DDDAConnector")
	if os.MkdirAll(dir, 0700) != nil {
		return
	}
	path := filepath.Join(dir, "connector-status.log")
	if st, e := os.Stat(path); e == nil && st.Size() > 256<<10 {
		if os.Rename(path, path+".previous") != nil {
			return
		}
	}
	f, e := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if e == nil {
		_, _ = f.WriteString(time.Now().UTC().Format(time.RFC3339) + " " + s + "\n")
		f.Close()
	}
}
func (a *app) controls() {
	a.mu.Lock()
	busy, connected := a.busy, a.engine != nil
	a.mu.Unlock()
	on := func(h uintptr, b bool) {
		v := uintptr(0)
		if b {
			v = 1
		}
		enable.Call(h, v)
	}
	on(a.connect, !busy && !connected)
	on(a.gateway, !busy && !connected)
	on(a.key, !busy && !connected)
	on(a.disconnect, busy || connected)
	on(a.recover, !busy)
}
func (a *app) start() {
	if a.testConnect != nil {
		a.testConnect()
		return
	}
	a.mu.Lock()
	if a.busy || a.engine != nil {
		a.mu.Unlock()
		return
	}
	a.busy = true
	a.mu.Unlock()
	cfg := a.cfg
	cfg.Address = strings.TrimSpace(readText(a.gateway, 256))
	key := []byte(strings.TrimSpace(readText(a.key, 128)))
	text(a.key, "")
	send.Call(a.key, 0xCD, 0, 0)
	a.controls()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	a.mu.Lock()
	a.cancel = cancel
	a.mu.Unlock()
	go func() {
		defer cancel()
		defer clear(key)
		a.emit("Authenticating gateway. Hosts changes require separate consent.")
		var nonce [16]byte
		_, err := rand.Read(nonce[:])
		lease := hex.EncodeToString(nonce[:])
		owner, e := processOwner(uint32(os.Getpid()))
		if err == nil {
			err = e
		}
		var engine *connector.Engine
		if err == nil {
			engine, err = connector.Start(ctx, cfg, key, "127.0.0.1:12501", lease, systemRedirector{owner: owner}, a.emit)
		}
		a.mu.Lock()
		a.busy = false
		a.engine = engine
		a.lease = lease
		a.mu.Unlock()
		if err != nil {
			a.emit(humanError(err))
		} else {
			a.emit("Connected: authenticated tunnel. Launch the game normally.\r\nNative game TLS compatibility on a clean PC is unverified.")
			go func() {
				<-engine.Done()
				a.mu.Lock()
				if engine.RestoreError() == nil && a.engine == engine {
					a.engine = nil
				}
				a.mu.Unlock()
				post.Call(a.window, 0x8002, 0, 0)
			}()
		}
		post.Call(a.window, 0x8002, 0, 0)
	}()
}
func humanError(e error) string {
	if errors.Is(e, tunnel.ErrAuth) {
		return "Gateway refused the connection. Check your Access Key and retry. Nothing was redirected."
	}
	if errors.Is(e, tunnel.ErrTLS) {
		return "Gateway unreachable or TLS verification failed. Check gateway address and trust configuration."
	}
	if errors.Is(e, connector.ErrPort) {
		return "127.0.0.1:12501 is already in use. Close the other local server/connector."
	}
	if errors.Is(e, connector.ErrLimits) {
		return "Invalid health_probe_interval or max_game_streams in connector.json."
	}
	return "Connection/hosts setup did not complete. Check consent, local port, conflicting entries and Recover hosts before retrying."
}
func (a *app) stop() {
	a.mu.Lock()
	engine := a.engine
	busy := a.busy
	if busy && a.cancel != nil {
		a.cancel()
	}
	if engine == nil {
		a.mu.Unlock()
		return
	}
	a.busy = true
	a.mu.Unlock()
	a.controls()
	go func() {
		ctx, c := context.WithTimeout(context.Background(), 2*time.Minute)
		defer c()
		err := engine.Stop(ctx)
		a.mu.Lock()
		a.busy = false
		if err == nil {
			a.engine = nil
		}
		a.mu.Unlock()
		if err != nil {
			a.mu.Lock()
			a.wantClose = false
			a.mu.Unlock()
			a.emit("Disconnected; hosts recovery still needs elevation. Use Recover hosts.")
		}
		post.Call(a.window, 0x8002, 0, 0)
	}()
}
func (a *app) recovery() {
	a.mu.Lock()
	if a.busy {
		a.mu.Unlock()
		return
	}
	if a.engine != nil && !a.engine.Stopped() {
		a.mu.Unlock()
		a.stop()
		return
	}
	a.busy = true
	lease := a.lease
	a.mu.Unlock()
	a.controls()
	go func() {
		owner, _ := processOwner(uint32(os.Getpid()))
		op := "recover"
		ctx, c := context.WithTimeout(context.Background(), 2*time.Minute)
		defer c()
		e := runElevated(ctx, op, lease, owner)
		a.mu.Lock()
		a.busy = false
		if e == nil {
			a.engine = nil
			a.lease = ""
		}
		a.mu.Unlock()
		if e == nil {
			a.emit("Connector-owned hosts state recovered.")
		} else {
			a.emit("Recovery refused or incomplete. Follow the manual recovery guide; unrelated state was not overwritten.")
		}
		post.Call(a.window, 0x8002, 0, 0)
	}()
}
func windowProc(h uintptr, msg uint32, w, l uintptr) (result uintptr) {
	defer func() {
		if recover() != nil {
			result = 0
		}
	}()
	a := activeApp
	switch msg {
	case 0x111:
		if a == nil {
			break
		}
		switch w & 0xffff {
		case 101:
			a.start()
		case 102:
			a.stop()
		case 103:
			v, _, _ := send.Call(a.diagnostics, 0xF0, 0, 0)
			a.mu.Lock()
			a.logging = v == 1
			a.mu.Unlock()
		case 104:
			a.recovery()
		}
		return 0
	case 0x8001:
		if a != nil {
			a.mu.Lock()
			s := a.statusText
			a.mu.Unlock()
			text(a.status, s)
		}
		return 0
	case 0x8002:
		if a != nil {
			a.controls()
			a.mu.Lock()
			closeNow := a.wantClose && !a.busy && a.engine == nil
			closing := a.wantClose && !a.busy && a.engine != nil
			a.mu.Unlock()
			if closeNow {
				post.Call(h, 0x10, 0, 0)
			} else if closing {
				a.stop()
			}
		}
		return 0
	case 0x10:
		if a != nil {
			a.mu.Lock()
			pending := a.busy || a.engine != nil
			a.wantClose = true
			a.mu.Unlock()
			if pending {
				a.stop()
				return 0
			}
			m, e := systemManager()
			if e == nil {
				if _, e = os.Stat(m.Journal); e == nil && message(h, "Hosts recovery is still pending. Exit anyway and recover on the next launch?", connectorTitle, 0x34) != 6 {
					a.wantClose = false
					return 0
				}
			}
		}
		destroy.Call(h)
		return 0
	case 2:
		user.NewProc("PostQuitMessage").Call(0)
		return 0
	}
	r, _, _ := defProc.Call(h, uintptr(msg), w, l)
	return r
}
func createWindow(a *app, visible bool) error {
	activeApp = a
	instance, _, _ := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetModuleHandleW").Call(0)
	name := utf("DDDAConnectorPhase4A")
	cursor, _, _ := user.NewProc("LoadCursorW").Call(0, 32512)
	wc := windowClass{Procedure: windows.NewCallback(windowProc), Instance: instance, Cursor: cursor, Background: 6, ClassName: name}
	wc.Size = uint32(unsafe.Sizeof(wc))
	user.NewProc("RegisterClassExW").Call(uintptr(unsafe.Pointer(&wc)))
	h, _, _ := create.Call(0, uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(utf(connectorTitle))), 0x00CA0000, 200, 200, 640, 390, 0, 0, instance, 0)
	if h == 0 {
		return errors.New("native window creation failed")
	}
	a.window = h
	child := func(class, label string, style uint32, x, y, width, height, id int) uintptr {
		c, _, _ := create.Call(0, uintptr(unsafe.Pointer(utf(class))), uintptr(unsafe.Pointer(utf(label))), uintptr(style|0x50000000), uintptr(x), uintptr(y), uintptr(width), uintptr(height), h, uintptr(id), instance, 0)
		font, _, _ := windows.NewLazySystemDLL("gdi32.dll").NewProc("GetStockObject").Call(17)
		send.Call(c, 0x30, font, 1)
		return c
	}
	child("STATIC", "Gateway (hostname:port)", 0, 20, 20, 590, 22, 0)
	a.gateway = child("EDIT", a.cfg.Address, 0x00810080, 20, 44, 590, 27, 201)
	child("STATIC", "Access Key — kept in memory only", 0, 20, 86, 590, 22, 0)
	a.key = child("EDIT", "", 0x008100A0, 20, 110, 590, 27, 202)
	send.Call(a.key, 0xC5, 128, 0)
	send.Call(a.gateway, 0xC5, 256, 0)
	a.connect = child("BUTTON", "Connect", 0x10000, 20, 158, 130, 32, 101)
	a.disconnect = child("BUTTON", "Disconnect", 0x10000, 164, 158, 130, 32, 102)
	a.recover = child("BUTTON", "Recover hosts", 0x10000, 308, 158, 140, 32, 104)
	a.diagnostics = child("BUTTON", "Secret-free diagnostic log", 0x10003, 20, 206, 500, 24, 103)
	a.status = child("STATIC", "Disconnected. Connect authenticates first; only hosts changes request elevation.\r\nOnly game-server-dd.gog.com is redirected. Game files and saves are untouched.", 0, 20, 244, 590, 80, 0)
	a.controls()
	if visible {
		user.NewProc("ShowWindow").Call(h, 5)
		user.NewProc("UpdateWindow").Call(h)
	}
	return nil
}
func Main(args []string) int {
	if len(args) > 0 && args[0] == "--hosts-action" {
		return helper(args)
	}
	if len(args) > 0 {
		return 2
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	a := &app{cfg: tunnel.ClientConfig{Address: "gateway.example.invalid:14443"}}
	exe, e := os.Executable()
	if e == nil {
		path := filepath.Join(filepath.Dir(exe), "connector.json")
		if _, e = os.Stat(path); e == nil {
			if access.ReadPrivateJSON(path, 65536, &a.cfg) != nil {
				message(0, "Invalid connector.json. Secrets are not accepted in configuration.", connectorTitle, 0x10)
				return 2
			}
		}
	}
	if createWindow(a, true) != nil {
		return 2
	}
	m, e := systemManager()
	if e == nil {
		if _, e = os.Stat(m.Journal); e == nil {
			a.emit("Previous connector hosts state exists. Use Recover hosts before connecting.")
		}
	}
	var msg winMessage
	for {
		r, _, _ := user.NewProc("GetMessageW").Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		if v, _, _ := user.NewProc("IsDialogMessageW").Call(a.window, uintptr(unsafe.Pointer(&msg))); v == 0 {
			user.NewProc("TranslateMessage").Call(uintptr(unsafe.Pointer(&msg)))
			user.NewProc("DispatchMessageW").Call(uintptr(unsafe.Pointer(&msg)))
		}
	}
	return 0
}

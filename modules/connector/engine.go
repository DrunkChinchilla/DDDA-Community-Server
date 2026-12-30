// Package connector exposes only a loopback listener. The original game's TLS
// bytes are relayed through a separately verified authenticated TLS connection.
package connector

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/atvaark/dragons-dogma-server/modules/tunnel"
)

type Redirector interface {
	Apply(context.Context, string) error
	Restore(context.Context, string) error
}

var ErrPort = errors.New("local game port is already in use")
var ErrLimits = errors.New("invalid connector health probe interval or stream limit")

type Engine struct {
	mu          sync.Mutex
	cfg         tunnel.ClientConfig
	key         []byte
	listener    net.Listener
	connections map[net.Conn]bool
	ctx         context.Context
	cancel      context.CancelFunc
	workers     sync.WaitGroup
	once        sync.Once
	redirect    Redirector
	lease       string
	stopped     chan struct{}
	stopErr     error
	status      func(string)
}

func Start(ctx context.Context, cfg tunnel.ClientConfig, key []byte, local, lease string, redirect Redirector, status func(string)) (*Engine, error) {
	if redirect == nil || lease == "" {
		return nil, errors.New("redirection consent required")
	}
	var probeInterval time.Duration
	if cfg.ProbeInterval != "" {
		var err error
		probeInterval, err = time.ParseDuration(cfg.ProbeInterval)
		if err != nil || probeInterval != 0 && (probeInterval < 10*time.Second || probeInterval > time.Hour) {
			return nil, ErrLimits
		}
	}
	if cfg.MaxStreams == 0 {
		cfg.MaxStreams = 16
	}
	if cfg.MaxStreams < 1 || cfg.MaxStreams > 64 {
		return nil, ErrLimits
	}
	host, _, err := net.SplitHostPort(local)
	if err != nil || host != "127.0.0.1" {
		return nil, errors.New("connector must bind IPv4 loopback")
	}
	listener, err := net.Listen("tcp4", local)
	if err != nil {
		return nil, ErrPort
	}
	ok := false
	defer func() {
		if !ok {
			listener.Close()
		}
	}()
	probe, err := cfg.Dial(ctx, key, tunnel.Probe)
	if err != nil {
		return nil, err
	}
	probe.Close()
	if err = redirect.Apply(ctx, lease); err != nil {
		recoverCtx, c := context.WithTimeout(context.Background(), 2*time.Minute)
		defer c()
		_ = redirect.Restore(recoverCtx, lease)
		return nil, err
	}
	if ctx.Err() != nil {
		recoverCtx, c := context.WithTimeout(context.Background(), 2*time.Minute)
		defer c()
		_ = redirect.Restore(recoverCtx, lease)
		return nil, ctx.Err()
	}
	ctx, cancel := context.WithCancel(context.Background())
	e := &Engine{cfg: cfg, key: append([]byte(nil), key...), listener: listener, ctx: ctx, cancel: cancel, connections: map[net.Conn]bool{}, redirect: redirect, lease: lease, stopped: make(chan struct{}), status: status}
	e.workers.Add(1)
	if probeInterval > 0 {
		e.workers.Add(1)
		go e.health(probeInterval)
	}
	go e.serve()
	ok = true
	return e, nil
}
func (e *Engine) Addr() net.Addr        { return e.listener.Addr() }
func (e *Engine) Done() <-chan struct{} { return e.stopped }
func (e *Engine) Stopped() bool {
	select {
	case <-e.stopped:
		return true
	default:
		return false
	}
}
func (e *Engine) RestoreError() error {
	if !e.Stopped() {
		return errors.New("disconnect pending")
	}
	return e.stopErr
}
func (e *Engine) copyKey() []byte {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]byte(nil), e.key...)
}
func (e *Engine) message(s string) {
	if e.status != nil {
		e.status(s)
	}
}
func (e *Engine) serve() {
	defer e.workers.Done()
	for {
		local, err := e.listener.Accept()
		if err != nil {
			return
		}
		e.mu.Lock()
		if len(e.connections) >= e.cfg.MaxStreams || e.ctx.Err() != nil {
			e.mu.Unlock()
			local.Close()
			continue
		}
		e.connections[local] = true
		e.workers.Add(1)
		e.mu.Unlock()
		go func() {
			defer e.workers.Done()
			defer local.Close()
			defer func() { e.mu.Lock(); delete(e.connections, local); e.mu.Unlock() }()
			key := e.copyKey()
			ctx, cancel := context.WithTimeout(e.ctx, 5*time.Second)
			remote, err := e.cfg.Dial(ctx, key, tunnel.Stream)
			cancel()
			clear(key)
			if err != nil {
				if e.ctx.Err() == nil {
					e.message("Game connection failed. Check Gateway access and retry in the game.")
				}
				return
			}
			defer remote.Close()
			_ = tunnel.Relay(e.ctx, local, remote, 90*time.Second)
		}()
	}
}
func (e *Engine) health(interval time.Duration) {
	defer e.workers.Done()
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-e.ctx.Done():
			return
		case <-tick.C:
			key := e.copyKey()
			ctx, cancel := context.WithTimeout(e.ctx, 5*time.Second)
			probe, err := e.cfg.Dial(ctx, key, tunnel.Probe)
			cancel()
			clear(key)
			if err != nil {
				if e.ctx.Err() == nil {
					e.message("Gateway health check failed. The next game connection will authenticate again.")
				}
				continue
			}
			probe.Close()
		}
	}
}
func (e *Engine) Stop(ctx context.Context) error {
	e.once.Do(func() {
		e.cancel()
		e.listener.Close()
		e.mu.Lock()
		for c := range e.connections {
			c.Close()
		}
		clear(e.key)
		e.key = nil
		e.mu.Unlock()
		go func() {
			e.workers.Wait()
			restoreCtx, c := context.WithTimeout(context.Background(), 2*time.Minute)
			defer c()
			e.stopErr = e.redirect.Restore(restoreCtx, e.lease)
			if e.stopErr != nil {
				e.message("Disconnected. Hosts recovery requires consent/elevation.")
			} else {
				e.message("Disconnected; connector-owned redirection restored.")
			}
			close(e.stopped)
		}()
	})
	select {
	case <-e.stopped:
		return e.stopErr
	case <-ctx.Done():
		return errors.New("disconnect/recovery is still pending")
	}
}

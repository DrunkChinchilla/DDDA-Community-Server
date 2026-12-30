//go:build diagnostics

// Package localfault is a loopback-only experiment transport. It never logs or
// exports payload bytes and has no access to the game database or credentials.
package localfault

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

type Config struct {
	Listen               string
	Backend              string
	Certificate          tls.Certificate
	Roots                *x509.CertPool
	BackendServerName    string
	AbortWriteFooterOnce bool
	HoldAfterFault       bool    // Reject scoped auto-retries until proxy restart.
	TargetFilter         *uint64 // Optional experiment scope, not an identity/ACL check.
	OnFault              func()  // No payload, target ID, token or key is passed to the callback.
}
type Proxy struct {
	cfg         Config
	mu          sync.Mutex
	listener    net.Listener
	closed      bool
	connections map[net.Conn]bool
	workers     sync.WaitGroup
	faultMu     sync.Mutex
	armed       bool
	holding     bool
}

func loopback(address string, allowZero bool) error {
	host, port, err := net.SplitHostPort(address)
	if err != nil || host != "127.0.0.1" {
		return errors.New("only literal 127.0.0.1 endpoints are allowed")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 0 || n > 65535 || n == 0 && !allowZero {
		return errors.New("invalid local port")
	}
	return nil
}
func New(cfg Config) (*Proxy, error) {
	if err := loopback(cfg.Listen, true); err != nil {
		return nil, err
	}
	if err := loopback(cfg.Backend, false); err != nil {
		return nil, err
	}
	if cfg.Roots == nil || cfg.BackendServerName == "" || len(cfg.Certificate.Certificate) == 0 {
		return nil, errors.New("explicit TLS certificate, trust roots and backend server name required")
	}
	if cfg.HoldAfterFault && !cfg.AbortWriteFooterOnce {
		return nil, errors.New("holdAfterFault requires abortWriteFooterOnce")
	}
	p := &Proxy{cfg: cfg, connections: map[net.Conn]bool{}}
	p.armed = cfg.AbortWriteFooterOnce
	return p, nil
}
func (p *Proxy) Addr() net.Addr {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.listener == nil {
		return nil
	}
	return p.listener.Addr()
}
func (p *Proxy) ListenAndServe() error {
	l, err := tls.Listen("tcp", p.cfg.Listen, &tls.Config{Certificates: []tls.Certificate{p.cfg.Certificate}, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12})
	if err != nil {
		return err
	}
	p.mu.Lock()
	if p.closed || p.listener != nil {
		p.mu.Unlock()
		l.Close()
		return errors.New("proxy already closed or started")
	}
	p.listener = l
	p.mu.Unlock()
	for {
		c, err := l.Accept()
		if err != nil {
			p.mu.Lock()
			closed := p.closed
			p.mu.Unlock()
			if closed {
				return nil
			}
			return err
		}
		p.mu.Lock()
		if p.closed || len(p.connections) >= 8 {
			p.mu.Unlock()
			c.Close()
			continue
		}
		p.connections[c] = true
		p.workers.Add(1)
		p.mu.Unlock()
		go p.serve(c)
	}
}
func (p *Proxy) Close() error {
	p.mu.Lock()
	p.closed = true
	var err error
	if p.listener != nil {
		err = p.listener.Close()
	}
	for c := range p.connections {
		c.Close()
	}
	p.mu.Unlock()
	p.workers.Wait()
	if errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}
func (p *Proxy) serve(front net.Conn) {
	defer p.workers.Done()
	defer func() { front.Close(); p.mu.Lock(); delete(p.connections, front); p.mu.Unlock() }()
	front.SetDeadline(time.Now().Add(30 * time.Second))
	if err := front.(*tls.Conn).Handshake(); err != nil {
		return
	}
	back, err := tls.DialWithDialer(&net.Dialer{Timeout: 30 * time.Second}, "tcp", p.cfg.Backend, &tls.Config{RootCAs: p.cfg.Roots, ServerName: p.cfg.BackendServerName, MinVersion: tls.VersionTLS12})
	if err != nil {
		return
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		back.Close()
		return
	}
	p.connections[back] = true
	p.mu.Unlock()
	defer func() { back.Close(); p.mu.Lock(); delete(p.connections, back); p.mu.Unlock() }()
	front.SetDeadline(time.Now().Add(5 * time.Minute))
	back.SetDeadline(time.Now().Add(5 * time.Minute))
	done := make(chan error, 2)
	go func() { _, err := io.Copy(front, back); done <- err }()
	go func() { done <- p.requests(front, back) }()
	<-done
	front.Close()
	back.Close()
	<-done
}
func (p *Proxy) requests(front io.Reader, back io.Writer) error {
	var target uint64
	known := false
	for {
		var header [8]byte
		if _, err := io.ReadFull(front, header[:]); err != nil {
			return err
		}
		length := int(binary.BigEndian.Uint16(header[0:2]))
		name := binary.BigEndian.Uint16(header[4:6])
		request := header[6] == 0x01
		// 0x1206 is TusUserAreaWriteRequestFooter, an empty request. Stop BEFORE
		// forwarding it, so the unchanged Phase1 backend cannot reach Put.
		matches := p.cfg.TargetFilter == nil || known && target == *p.cfg.TargetFilter
		if request && name == 0x1206 && length == 0 && matches {
			p.faultMu.Lock()
			first, drop := p.armed, p.armed || p.holding
			if p.armed {
				p.armed = false
				p.holding = p.cfg.HoldAfterFault
			}
			p.faultMu.Unlock()
			if drop {
				if first && p.cfg.OnFault != nil {
					p.cfg.OnFault()
				}
				return errors.New("local test footer deliberately not forwarded")
			}
		}
		if _, err := back.Write(header[:]); err != nil {
			return err
		}
		if request && name == 0x1204 {
			// Only this non-auth header is inspected for optional target scope.
			body := make([]byte, length)
			if _, err := io.ReadFull(front, body); err != nil {
				return err
			}
			known = false
			if len(body) >= 6 {
				n := int(binary.BigEndian.Uint16(body[4:6]))
				if n <= len(body)-6 {
					id, err := strconv.ParseUint(string(body[6:6+n]), 16, 64)
					if err == nil {
						target, known = id, true
					}
				}
			}
			if len(body) > 0 {
				if _, err := back.Write(body); err != nil {
					return err
				}
			}
			continue
		}
		// Authentication and all other payloads are forwarded as opaque bytes.
		if length > 0 {
			if _, err := io.CopyN(back, front, int64(length)); err != nil {
				return err
			}
		}
	}
}

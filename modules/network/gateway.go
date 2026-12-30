package network

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/atvaark/dragons-dogma-server/modules/access"
	"github.com/atvaark/dragons-dogma-server/modules/tunnel"
)

type boundNativeConn struct {
	*tls.Conn
	session *access.KeySession
}
type GatewayConfig struct {
	TLS                    *tls.Config
	Keys                   *access.KeyManager
	MaxConnections         int
	MaxUnauthenticated     int
	AuthTimeout            time.Duration
	MaxAuthAttempts        int
	MaxAuthFailuresPerPeer int
}

type authRate struct {
	mu             sync.Mutex
	peers          map[string]ratePeer
	start          time.Time
	attempts       int
	maxAttempts    int
	maxPeerFailure int
}
type ratePeer struct {
	start    time.Time
	failures int
}

func (r *authRate) allow(host string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	if now.Sub(r.start) >= time.Minute {
		r.start = now
		r.attempts = 0
	}
	p := r.peers[host]
	if r.attempts >= r.maxAttempts || now.Sub(p.start) < time.Minute && p.failures >= r.maxPeerFailure {
		return false
	}
	r.attempts++
	return true
}
func (r *authRate) failed(host string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	p, tracked := r.peers[host]
	if !tracked && len(r.peers) >= 256 {
		for peer, failure := range r.peers {
			if now.Sub(failure.start) >= time.Minute {
				delete(r.peers, peer)
			}
		}
		if len(r.peers) >= 256 {
			// The global attempt limit still applies without storing this peer.
			return
		}
	}
	if now.Sub(p.start) >= time.Minute {
		p = ratePeer{start: now}
	}
	p.failures++
	r.peers[host] = p
}

// WithDefaults validates the listener's resource limits without starting it.
func (cfg GatewayConfig) WithDefaults() (GatewayConfig, error) {
	if cfg.MaxConnections == 0 {
		cfg.MaxConnections = 64
	}
	if cfg.MaxUnauthenticated == 0 {
		cfg.MaxUnauthenticated = min(8, cfg.MaxConnections)
	}
	if cfg.AuthTimeout == 0 {
		cfg.AuthTimeout = 5 * time.Second
	}
	if cfg.MaxAuthAttempts == 0 {
		cfg.MaxAuthAttempts = 600
	}
	if cfg.MaxAuthFailuresPerPeer == 0 {
		cfg.MaxAuthFailuresPerPeer = min(5, cfg.MaxAuthAttempts)
	}
	if cfg.MaxConnections < 1 || cfg.MaxConnections > 1024 ||
		cfg.MaxUnauthenticated < 1 || cfg.MaxUnauthenticated > min(64, cfg.MaxConnections) ||
		cfg.AuthTimeout <= 0 || cfg.AuthTimeout > 10*time.Second ||
		cfg.MaxAuthAttempts < 1 || cfg.MaxAuthAttempts > 60000 ||
		cfg.MaxAuthFailuresPerPeer < 1 || cfg.MaxAuthFailuresPerPeer > cfg.MaxAuthAttempts {
		return cfg, errors.New("invalid gateway bounds")
	}
	return cfg, nil
}

// ServeGateway is the only listener in GatewayOnly mode. No local/public raw
// backend socket exists; the bound identity is an in-process session capability.
func (s *Server) ServeGateway(listener net.Listener, cfg GatewayConfig) error {
	if listener == nil || !s.config.GatewayOnly || cfg.Keys == nil || cfg.TLS == nil || cfg.TLS.MinVersion < tls.VersionTLS13 {
		if listener != nil {
			listener.Close()
		}
		return errors.New("authenticated gateway configuration required")
	}
	cfg, err := cfg.WithDefaults()
	if err != nil {
		listener.Close()
		return err
	}
	s.mutex.Lock()
	if s.closed || s.listener != nil {
		s.mutex.Unlock()
		listener.Close()
		return errors.New("gateway unavailable")
	}
	s.listener = listener
	s.mutex.Unlock()
	pending := make(chan struct{}, cfg.MaxUnauthenticated)
	rate := &authRate{
		peers: map[string]ratePeer{}, maxAttempts: cfg.MaxAuthAttempts,
		maxPeerFailure: cfg.MaxAuthFailuresPerPeer,
	}
	for {
		raw, e := listener.Accept()
		if e != nil {
			s.mutex.Lock()
			closed := s.closed
			s.mutex.Unlock()
			if closed {
				return nil
			}
			return errors.New("gateway listener stopped")
		}
		host, _, e := net.SplitHostPort(raw.RemoteAddr().String())
		if e != nil {
			raw.Close()
			continue
		}
		s.mutex.Lock()
		if s.closed || len(s.connections) >= cfg.MaxConnections {
			s.mutex.Unlock()
			raw.Close()
			continue
		}
		select {
		case pending <- struct{}{}:
		default:
			s.mutex.Unlock()
			raw.Close()
			continue
		}
		if !rate.allow(host) {
			<-pending
			s.mutex.Unlock()
			raw.Close()
			continue
		}
		id := atomic.AddInt64(&s.connID, 1)
		s.connections[id] = raw
		s.workers.Add(1)
		s.mutex.Unlock()
		go func() {
			handed := false
			defer func() {
				if !handed {
					raw.Close()
					s.mutex.Lock()
					delete(s.connections, id)
					s.mutex.Unlock()
					s.workers.Done()
				}
			}()
			outer := tls.Server(raw, cfg.TLS)
			deadline := time.Now().Add(cfg.AuthTimeout)
			_ = outer.SetDeadline(deadline)
			ctx, cancel := context.WithDeadline(s.ctx, deadline)
			authenticated := false
			session, mode, err := func() (*access.KeySession, byte, error) {
				defer func() { <-pending }()
				if outer.HandshakeContext(ctx) != nil || outer.ConnectionState().NegotiatedProtocol != tunnel.ALPN {
					return nil, 0, access.ErrCredential
				}
				mode, key, e := tunnel.ReadAuth(outer)
				defer clear(key)
				if e != nil {
					return nil, 0, e
				}
				session, e := cfg.Keys.Authenticate(ctx, key)
				if e != nil {
					return nil, 0, e
				}
				authenticated = true
				if _, e = outer.Write([]byte{1}); e != nil {
					session.Release()
					return nil, 0, e
				}
				return session, mode, nil
			}()
			cancel()
			if err != nil {
				if !authenticated && !errors.Is(err, access.ErrSessionCapacity) {
					rate.failed(host)
				}
				return
			}
			defer session.Release()
			if mode == tunnel.Probe {
				return
			}
			_ = outer.SetDeadline(time.Time{})
			native := &boundNativeConn{Conn: tls.Server(outer, s.config.tlsConfig), session: session}
			done := make(chan struct{})
			defer close(done)
			go func() {
				select {
				case <-session.Done():
					raw.Close()
				case <-done:
				}
			}()
			handed = true
			s.handleConnection(native, id)
		}()
	}
}

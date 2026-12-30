// Package tunnel carries the unchanged native TLS byte stream after outer TLS
// and Access Key authentication. It carries no client-supplied identity metadata.
package tunnel

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"time"
)

const ALPN = "ddda-gateway/1"
const magic = "DDDA-GW1"
const Probe byte = 0
const Stream byte = 1

var ErrAuth = errors.New("gateway access denied")
var ErrTLS = errors.New("gateway TLS verification or handshake failed")

func ReadAuth(c net.Conn) (byte, []byte, error) {
	var h [11]byte
	if _, e := io.ReadFull(c, h[:]); e != nil {
		return 0, nil, ErrAuth
	}
	n := int(binary.BigEndian.Uint16(h[9:]))
	if string(h[:8]) != magic || (h[8] != Probe && h[8] != Stream) || n != 87 {
		return 0, nil, ErrAuth
	}
	key := make([]byte, n)
	if _, e := io.ReadFull(c, key); e != nil {
		clear(key)
		return 0, nil, ErrAuth
	}
	return h[8], key, nil
}
func WriteAuth(c net.Conn, key []byte, kind byte) error {
	if len(key) != 87 || (kind != Probe && kind != Stream) {
		return ErrAuth
	}
	var h [11]byte
	copy(h[:], magic)
	h[8] = kind
	binary.BigEndian.PutUint16(h[9:], uint16(len(key)))
	if e := writeAll(c, h[:]); e != nil {
		return ErrAuth
	}
	return writeAll(c, key)
}
func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, e := w.Write(b)
		if e != nil {
			return e
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

type ClientConfig struct {
	Address       string `json:"gateway"`
	ServerName    string `json:"server_name,omitempty"`
	TrustRoot     string `json:"test_trust_root,omitempty"`
	ProbeInterval string `json:"health_probe_interval,omitempty"`
	MaxStreams    int    `json:"max_game_streams,omitempty"`
}

func (c ClientConfig) TLSConfig() (*tls.Config, error) {
	host, _, e := net.SplitHostPort(c.Address)
	if e != nil || host == "" {
		return nil, errors.New("gateway must be a hostname:port")
	}
	name := c.ServerName
	if name == "" {
		name = host
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: name, NextProtos: []string{ALPN}}
	if c.TrustRoot != "" {
		f, e := os.Open(c.TrustRoot)
		if e != nil {
			return nil, ErrTLS
		}
		b, e := io.ReadAll(io.LimitReader(f, (1<<20)+1))
		f.Close()
		if e != nil || len(b) > 1<<20 {
			return nil, ErrTLS
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(b) {
			return nil, ErrTLS
		}
		cfg.RootCAs = roots
	}
	return cfg, nil
}
func (c ClientConfig) Dial(ctx context.Context, key []byte, kind byte) (*tls.Conn, error) {
	cfg, e := c.TLSConfig()
	if e != nil {
		return nil, e
	}
	dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: cfg}
	conn, e := dialer.DialContext(ctx, "tcp", c.Address)
	if e != nil {
		return nil, ErrTLS
	}
	tlsConn := conn.(*tls.Conn)
	ok := false
	defer func() {
		if !ok {
			conn.Close()
		}
	}()
	if tlsConn.ConnectionState().NegotiatedProtocol != ALPN {
		return nil, ErrTLS
	}
	deadline := time.Now().Add(5 * time.Second)
	if d, has := ctx.Deadline(); has && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	if WriteAuth(conn, key, kind) != nil {
		return nil, ErrAuth
	}
	var response [1]byte
	if _, e = io.ReadFull(conn, response[:]); e != nil || response[0] != 1 {
		return nil, ErrAuth
	}
	if conn.SetDeadline(time.Time{}) != nil {
		return nil, ErrAuth
	}
	ok = true
	return tlsConn, nil
}

// Relay bounds buffers, idle I/O, writes and total lifetime. EOF half-closes the
// opposite write side, allowing an outstanding response to finish; never replay.
func Relay(ctx context.Context, a, b net.Conn, idle time.Duration) error {
	if idle <= 0 {
		idle = 90 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	done := make(chan error, 2)
	copyOne := func(dst, src net.Conn) {
		buf := make([]byte, 32<<10)
		for {
			_ = src.SetReadDeadline(time.Now().Add(idle))
			n, e := src.Read(buf)
			if n > 0 {
				_ = dst.SetWriteDeadline(time.Now().Add(15 * time.Second))
				if w := writeAll(dst, buf[:n]); w != nil {
					done <- w
					return
				}
			}
			if e != nil {
				if e == io.EOF {
					if cw, ok := dst.(interface{ CloseWrite() error }); ok {
						e = cw.CloseWrite()
					} else {
						e = nil
					}
				}
				done <- e
				return
			}
		}
	}
	go copyOne(a, b)
	go copyOne(b, a)
	var result error
	for i := 0; i < 2; i++ {
		select {
		case e := <-done:
			if e != nil && result == nil {
				result = e
				a.Close()
				b.Close()
			}
		case <-ctx.Done():
			a.Close()
			b.Close()
			for ; i < 2; i++ {
				<-done
			}
			return ctx.Err()
		}
	}
	return result
}

//go:build diagnostics

package cmd

import (
	"context"
	"crypto/tls"
	"errors"
	"github.com/atvaark/dragons-dogma-server/modules/access"
	"github.com/atvaark/dragons-dogma-server/modules/db"
	"github.com/atvaark/dragons-dogma-server/modules/network"
	"github.com/atvaark/dragons-dogma-server/modules/rewardtest"
	"github.com/atvaark/dragons-dogma-server/modules/tunnel"
	"github.com/urfave/cli"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

type gatewayFile struct {
	Schema                 int    `json:"schema"`
	Listen                 string `json:"listen"`
	Mode                   string `json:"mode"`
	Participants           string `json:"participants"`
	Keys                   string `json:"keys"`
	Database               string `json:"database"`
	Plan                   string `json:"plan,omitempty"`
	Trace                  string `json:"trace"`
	GatewayCert            string `json:"gateway_cert"`
	GatewayKey             string `json:"gateway_key"`
	NativeCert             string `json:"native_cert"`
	NativeKey              string `json:"native_key"`
	EmptyUnknownUserAreas  bool   `json:"empty_unknown_userareas,omitempty"`
	MaxConnections         int    `json:"max_connections,omitempty"`
	MaxUnauthenticated     int    `json:"max_unauthenticated,omitempty"`
	AuthTimeoutSeconds     int    `json:"auth_timeout_seconds,omitempty"`
	MaxAuthAttempts        int    `json:"auth_attempts_per_minute,omitempty"`
	MaxAuthFailuresPerPeer int    `json:"auth_failures_per_ip_per_minute,omitempty"`
	MaxPerParticipant      int    `json:"connections_per_participant,omitempty"`
}

var GatewayCommand = cli.Command{Name: "gateway", Usage: "Authenticated TLS gateway, no raw backend listener", Flags: []cli.Flag{cli.StringFlag{Name: "config"}, cli.BoolFlag{Name: "allowRemoteGateway"}, cli.BoolFlag{Name: "ackDisposableTrial"}, cli.BoolFlag{Name: "ackUnprovenOrigin"}}, Action: runGateway}

func runGateway(c *cli.Context) (returnErr error) {
	var cfg gatewayFile
	if access.ReadPrivateJSON(c.String("config"), 65536, &cfg) != nil || cfg.Schema != 1 || cfg.Database == "" || cfg.Trace == "" {
		return errors.New("explicit gateway configuration required")
	}
	if cfg.AuthTimeoutSeconds < 0 || cfg.AuthTimeoutSeconds > 10 {
		return errors.New("invalid gateway authentication timeout")
	}
	gatewayConfig, err := (network.GatewayConfig{
		MaxConnections: cfg.MaxConnections, MaxUnauthenticated: cfg.MaxUnauthenticated,
		AuthTimeout:     time.Duration(cfg.AuthTimeoutSeconds) * time.Second,
		MaxAuthAttempts: cfg.MaxAuthAttempts, MaxAuthFailuresPerPeer: cfg.MaxAuthFailuresPerPeer,
	}).WithDefaults()
	if err != nil {
		return err
	}
	if cfg.MaxPerParticipant == 0 {
		cfg.MaxPerParticipant = min(16, gatewayConfig.MaxConnections)
	}
	if cfg.MaxPerParticipant < 1 || cfg.MaxPerParticipant > gatewayConfig.MaxConnections {
		return errors.New("invalid gateway participant connection limit")
	}
	host, port, e := net.SplitHostPort(cfg.Listen)
	ip := net.ParseIP(host)
	if e != nil || ip == nil || port == "" || ip.IsUnspecified() || ip.IsMulticast() || !ip.IsLoopback() && !c.Bool("allowRemoteGateway") {
		return errors.New("explicit gateway bind/remote authorization required")
	}
	r, e := access.ReadRegistry(cfg.Participants)
	if e != nil || r.Transport != access.TransportGateway || (cfg.Mode != string(access.Community) && len(r.Participants) != 2) {
		return errors.New("invalid gateway registry or participant count")
	}
	directory, e := access.NewGatewayDirectory(r.Participants)
	if e != nil {
		return e
	}
	mode := access.Mode(cfg.Mode)
	if mode != access.Closed && mode != access.Experimental && mode != access.Community {
		return errors.New("unsupported gateway mode")
	}
	if mode == access.Community {
		for _, member := range r.Participants {
			if access.ValidateProfileBinding(member.IDSource, member.GOGUserID, member.GalaxyUser) != nil {
				return errors.New("community requires profile-bound registry entries")
			}
		}
	}
	var plan rewardtest.Plan
	if mode == access.Experimental {
		if !c.Bool("ackDisposableTrial") || !c.Bool("ackUnprovenOrigin") || rewardtest.ReadJSON(cfg.Plan, &plan) != nil || plan.Validate() != nil || plan.ApprovalMode() != rewardtest.Automatic {
			return errors.New("explicit automatic disposable experiment required")
		}
	} else if cfg.Plan != "" || c.Bool("ackDisposableTrial") || c.Bool("ackUnprovenOrigin") {
		return errors.New("trial options cannot weaken closed mode")
	}
	outerCert, e := tls.LoadX509KeyPair(cfg.GatewayCert, cfg.GatewayKey)
	if e != nil {
		return errors.New("gateway TLS certificate unavailable")
	}
	if _, e = tls.LoadX509KeyPair(cfg.NativeCert, cfg.NativeKey); e != nil {
		return errors.New("native TLS certificate unavailable; compatibility must be established separately")
	}
	newKeys := access.NewKeyManagerWithLimits
	if mode == access.Community {
		newKeys = access.NewCommunityKeyManager
	}
	keys, e := newKeys(cfg.Keys, cfg.Participants, directory, gatewayConfig.MaxConnections, cfg.MaxPerParticipant)
	if e != nil {
		return access.ErrCredential
	}
	defer keys.Close()
	scenario := "phase4a"
	if mode == access.Experimental {
		scenario = "phase4c"
	} else if cfg.EmptyUnknownUserAreas {
		scenario = "phase4b1"
	}
	if mode == access.Community {
		scenario = "phase5b"
	}
	trace, e := network.NewDiagnosticRecorder(network.DiagnosticConfig{Rotate: mode == access.Community, File: cfg.Trace, Scenario: scenario, MaxLogBytes: 16 << 20})
	if e != nil {
		return errors.New("new private diagnostic file required")
	}
	defer finishDiagnostics(trace)
	network.SetDebug(false)
	suffix := ".phase4a.db"
	open := db.NewDatabaseWithOptions
	if mode == access.Community {
		suffix = ".community.db"
		open = db.OpenCommunity
	}
	if !strings.HasSuffix(strings.ToLower(filepath.Base(cfg.Database)), suffix) {
		return errors.New("wrong dedicated database suffix; existing personal/test databases are forbidden")
	}
	if st, e := os.Lstat(cfg.Database); e == nil && !st.Mode().IsRegular() {
		return errors.New("database symlinks/nonregular files are forbidden")
	}
	database, e := open(cfg.Database, db.RewardStorageOptions{})
	if e != nil {
		return errors.New("dedicated database unavailable")
	}
	closeDB := true
	defer func() {
		if !closeDB {
			return
		}
		if returnErr == nil {
			returnErr = database.Close()
		} else {
			_ = database.Close()
		}
	}()
	serverConfig := network.ServerConfig{BindAddress: "127.0.0.1", GatewayOnly: true, Mode: mode, Identity: directory, AccessPolicy: access.ReadOnlyGroupPolicy{Directory: directory}, CertFile: cfg.NativeCert, KeyFile: cfg.NativeKey, MaxConnections: gatewayConfig.MaxConnections, Diagnostics: trace, EmptyUnknownUserAreas: cfg.EmptyUnknownUserAreas}
	if mode == access.Community {
		serverConfig.AccessPolicy = access.CommunityPolicy{Directory: directory}
	}
	if mode == access.Experimental {
		controller, e := rewardtest.NewController(plan, directory, database.(rewardtest.Store), "")
		if e != nil {
			return e
		}
		serverConfig.Trial = controller
		serverConfig.AccessPolicy = controller
	}
	srv, e := network.NewServer(serverConfig, database)
	if e != nil {
		return errors.New("native handler configuration failed")
	}
	listener, e := net.Listen("tcp", cfg.Listen)
	if e != nil {
		return errors.New("gateway bind failed")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	done := make(chan error, 1)
	gatewayConfig.TLS = &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{tunnel.ALPN}, Certificates: []tls.Certificate{outerCert}}
	gatewayConfig.Keys = keys
	go func() {
		done <- srv.ServeGateway(listener, gatewayConfig)
	}()
	log.Print("Authenticated gateway started; native game compatibility is not established by this message")
	select {
	case <-ctx.Done():
	case e = <-done:
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if se := srv.Shutdown(shutdown); se != nil {
		closeDB = false
		log.Print("Gateway drain incomplete; database is not closed under active handlers")
		return errors.New("gateway shutdown deadline exceeded")
	}
	log.Print("Gateway stopped")
	return e
}

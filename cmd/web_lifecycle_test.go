package cmd

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atvaark/dragons-dogma-server/modules/db"
	"github.com/atvaark/dragons-dogma-server/modules/network"
	"github.com/urfave/cli"
)

func webContext(t *testing.T, args ...string) *cli.Context {
	t.Helper()
	set := flag.NewFlagSet("synthetic", flag.ContinueOnError)
	for _, f := range WebCommand.Flags {
		f.Apply(set)
	}
	if err := set.Parse(args); err != nil {
		t.Fatal(err)
	}
	return cli.NewContext(cli.NewApp(), set, nil)
}

func TestWebConfigurationRequiresExplicitDBAndSafeModes(t *testing.T) {
	for _, args := range [][]string{{}, {"--databaseFile", "server.db"}, {"--databaseFile", "test.db"}, {"--databaseFile", filepath.Join(t.TempDir(), "new.db"), "--gameBind", "0.0.0.0"}, {"--databaseFile", filepath.Join(t.TempDir(), "new.db"), "--serverMode", "production"}, {"--databaseFile", filepath.Join(t.TempDir(), "new.db"), "--serverMode", "closed"}} {
		var cfg webConfig
		if cfg.parse(webContext(t, args...)) == nil {
			t.Fatal("unsafe CLI configuration accepted", args)
		}
	}
	var cfg webConfig
	if err := cfg.parse(webContext(t, "--databaseFile", filepath.Join(t.TempDir(), "new.db"))); err != nil || cfg.website || cfg.limits.BindAddress != "127.0.0.1" {
		t.Fatal("unsafe defaults", err)
	}
	err := runWeb(webContext(t))
	var exit cli.ExitCoder
	if !errors.As(err, &exit) || exit.ExitCode() == 0 {
		t.Fatal("startup error lacks nonzero exit code", err)
	}
}

func TestClosedConfigurationRejectsForwardingAndSecretFields(t *testing.T) {
	valid := `{"schema":1,"transport":"operator-verified-direct-vpn","participants":[{"participant":"lab-a","vpn_ip":"127.0.0.1","galaxy_user":"1111"},{"participant":"lab-b","vpn_ip":"127.0.0.2","galaxy_user":"2222"}]}`
	for _, text := range []string{valid, `{"schema":1,"transport":"forwarded-headers","participants":[]}`, `{"schema":1,"transport":"operator-verified-direct-vpn","private_key":"synthetic-do-not-collect","participants":[]}`} {
		path := filepath.Join(t.TempDir(), "participants.json")
		os.WriteFile(path, []byte(text), 0600)
		d, err := loadClosedParticipants(path)
		if text == valid {
			if err != nil || d == nil {
				t.Fatal(err)
			}
			var cfg webConfig
			if err := cfg.parse(webContext(t, "--databaseFile", filepath.Join(t.TempDir(), "new.db"), "--serverMode", "closed", "--closedTransportVerified", "--closedParticipants", path)); err != nil {
				t.Fatal(err)
			}
		} else if err == nil {
			t.Fatal("untrusted configuration accepted")
		}
	}
}

func runtimeConfig(t *testing.T) webConfig {
	t.Helper()
	directory := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certificate := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := filepath.Join(directory, "test.crt"), filepath.Join(directory, "test.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}), 0600); err != nil {
		t.Fatal(err)
	}
	return webConfig{databaseFile: filepath.Join(directory, "synthetic.db"), gameCertFile: certPath, gameKeyFile: keyPath, shutdownTimeout: time.Second, limits: network.ServerConfig{}, templateDir: filepath.Join(directory, "templates"), webRootURL: "http://localhost/"}
}

func TestStartupRollbackClosesDatabaseAndAlreadyBoundGameListener(t *testing.T) {
	for _, stage := range []string{"tls", "templates", "website_bind"} {
		t.Run(stage, func(t *testing.T) {
			cfg := runtimeConfig(t)
			if stage == "tls" {
				cfg.gameCertFile = filepath.Join(t.TempDir(), "missing.crt")
			} else {
				cfg.website = true
			}
			reserve, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			_, port, _ := net.SplitHostPort(reserve.Addr().String())
			cfg.gamePort, _ = strconv.Atoi(port)
			reserve.Close()
			if stage == "website_bind" {
				if err := os.MkdirAll(cfg.templateDir, 0700); err != nil {
					t.Fatal(err)
				}
				for _, name := range []string{"home.tmpl", "login.tmpl"} {
					os.WriteFile(filepath.Join(cfg.templateDir, name), []byte("synthetic"), 0600)
				}
				occupied, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer occupied.Close()
				_, p, _ := net.SplitHostPort(occupied.Addr().String())
				cfg.webPort, _ = strconv.Atoi(p)
			}
			if runtime, err := startWebRuntime(cfg); err == nil || runtime != nil {
				t.Fatal("failed startup reported ready")
			}
			reopened, err := db.NewDatabase(cfg.databaseFile)
			if err != nil {
				t.Fatal("database lock leaked", err)
			}
			reopened.Close()
			listener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", port))
			if err != nil {
				t.Fatal("game port leaked", err)
			}
			listener.Close()
		})
	}
}

func TestRuntimeWebsiteDisabledAndIdempotentShutdown(t *testing.T) {
	cfg := runtimeConfig(t)
	runtime, err := startWebRuntime(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		runtime.Shutdown(ctx)
	})
	if runtime.website != nil || runtime.webListener != nil {
		t.Fatal("website enabled by default")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := runtime.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if err := runtime.Shutdown(ctx); err != nil {
		t.Fatal("Close not idempotent", err)
	}
	if _, err := runtime.database.GetPawnRewards(1); err == nil {
		t.Fatal("database left open")
	}
	if runtime.Shutdown(nil) == nil {
		t.Fatal("nil shutdown context accepted")
	}
}

type syntheticDrain struct{ done chan struct{} }

func (d syntheticDrain) Shutdown(ctx context.Context) error {
	select {
	case <-d.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type observedDatabaseClose struct {
	db.Database
	closed atomic.Int32
}

func (d *observedDatabaseClose) Close() error { d.closed.Add(1); return d.Database.Close() }

func TestRuntimeDoesNotCloseDatabaseUnderUndrainedHandler(t *testing.T) {
	database, err := db.NewDatabase(filepath.Join(t.TempDir(), "synthetic.db"))
	if err != nil {
		t.Fatal(err)
	}
	d := &observedDatabaseClose{Database: database}
	defer database.Close()
	drain := syntheticDrain{done: make(chan struct{})}
	r := &webRuntime{database: d, game: drain, dbClosed: make(chan struct{})}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := r.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if d.closed.Load() != 0 {
		t.Fatal("DB closed while handler active")
	}
	close(drain.done)
	ctx2, cancel2 := context.WithTimeout(context.Background(), time.Second)
	defer cancel2()
	if err := r.Shutdown(ctx2); err != nil {
		t.Fatal(err)
	}
	if err := r.Shutdown(ctx2); err != nil || d.closed.Load() != 1 {
		t.Fatal("DB Close not ordered/idempotent", err)
	}
}

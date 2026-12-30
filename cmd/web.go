package cmd

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/atvaark/dragons-dogma-server/modules/access"
	"github.com/atvaark/dragons-dogma-server/modules/db"
	"github.com/atvaark/dragons-dogma-server/modules/network"
	"github.com/atvaark/dragons-dogma-server/modules/rewardtest"
	"github.com/atvaark/dragons-dogma-server/modules/website"
	"github.com/urfave/cli"
)

const (
	webPortFlagName     = "webPort"
	webSteamKeyFlagName = "webSteamKey"
	webRootURLFlagName  = "webRootURL"
	gamePortFlagName    = "gamePort"
	gameCertFileName    = "gameCertFile"
	gameKeyFileName     = "gameKeyFile"
	databaseFileName    = "databaseFile"

	webPortFlagDefault  = 12500
	webSteamKeyDefault  = ""
	webRootURLDefault   = "http://localhost"
	gamePortFlagDefault = 12501
	gameCertFileDefault = "server.crt"
	gameKeyFileDefault  = "server.key"
	databaseFileDefault = "server.db"
)

var WebCommand = cli.Command{
	Name:        "web",
	Description: "Starts the server",
	Flags: append([]cli.Flag{
		cli.IntFlag{Name: webPortFlagName, Value: webPortFlagDefault},
		cli.StringFlag{Name: webSteamKeyFlagName, Value: webSteamKeyDefault},
		cli.StringFlag{Name: webRootURLFlagName, Value: webRootURLDefault},
		cli.IntFlag{Name: gamePortFlagName, Value: gamePortFlagDefault},
		cli.StringFlag{Name: gameCertFileName, Value: gameCertFileDefault},
		cli.StringFlag{Name: gameKeyFileName, Value: gameKeyFileDefault},
		cli.StringFlag{Name: databaseFileName, Usage: "Explicit separate database path (required)"},
		cli.StringFlag{Name: "serverMode", Value: "local"},
		cli.StringFlag{Name: "gameBind", Value: "127.0.0.1"},
		cli.StringFlag{Name: "closedParticipants"},
		cli.StringFlag{Name: "closedVPNInterface"},
		cli.BoolFlag{Name: "closedTransportVerified"},
		cli.StringFlag{Name: "experimentalPlan"},
		cli.StringFlag{Name: "experimentalReviewDir"},
		cli.BoolFlag{Name: "ackDisposableTrial"},
		cli.BoolFlag{Name: "ackUnprovenOrigin"},
		cli.BoolFlag{Name: "website", Usage: "Enable the separate loopback Steam website"},
		cli.StringFlag{Name: "websiteTemplates", Value: "templates"},
		cli.DurationFlag{Name: "shutdownTimeout", Value: 10 * time.Second},
		cli.IntFlag{Name: "maxConnections", Value: 64},
		cli.DurationFlag{Name: "handshakeTimeout", Value: 30 * time.Second},
		cli.DurationFlag{Name: "readTimeout", Value: 2 * time.Minute},
		cli.DurationFlag{Name: "writeTimeout", Value: 2 * time.Minute},
		cli.DurationFlag{Name: "idleTimeout", Value: 10 * time.Minute},
		cli.DurationFlag{Name: "userAreaTimeout", Value: 5 * time.Minute},
		cli.BoolFlag{Name: "debug", Usage: "Enable detailed diagnostics (player IDs and reward references)"},
		cli.StringFlag{Name: "rewardStorageMode", Value: "normal", Usage: "normal or experimental guarded (unproven wire writes rejected)"},
		cli.Uint64Flag{Name: "rewardJournalMaxBytes", Value: 16 << 20},
		cli.Uint64Flag{Name: "rewardJournalMaxEntries", Value: 256},
		cli.DurationFlag{Name: "rewardJournalTTL", Value: 24 * time.Hour},
	}, diagnosticFlags()...),
	Action: runWeb,
}

type webConfig struct {
	webPort         int
	webSteamKey     string
	webRootURL      string
	gamePort        int
	gameCertFile    string
	gameKeyFile     string
	databaseFile    string
	limits          network.ServerConfig
	diagnostics     *network.DiagnosticRecorder
	rewardStorage   db.RewardStorageOptions
	website         bool
	templateDir     string
	shutdownTimeout time.Duration
	trialPlan       *rewardtest.Plan
	reviewDir       string
}

func (cfg *webConfig) parse(ctx *cli.Context) error {
	cfg.webPort = ctx.Int(webPortFlagName)
	cfg.webSteamKey = ctx.String(webSteamKeyFlagName)
	cfg.webRootURL = ctx.String(webRootURLFlagName)
	cfg.gamePort = ctx.Int(gamePortFlagName)
	cfg.gameCertFile = ctx.String(gameCertFileName)
	cfg.gameKeyFile = ctx.String(gameKeyFileName)
	cfg.databaseFile = ctx.String(databaseFileName)
	if !ctx.IsSet(databaseFileName) || strings.TrimSpace(cfg.databaseFile) == "" {
		return errors.New("explicit separate --databaseFile required")
	}
	resolved, err := filepath.Abs(cfg.databaseFile)
	if err != nil {
		return errors.New("invalid database path")
	}
	if path, e := filepath.EvalSymlinks(resolved); e == nil {
		resolved = path
	}
	switch strings.ToLower(filepath.Base(resolved)) {
	case "server.db", "server-backup.db", "test.db":
		return errors.New("working database names are refused in this test build")
	}
	cfg.databaseFile = resolved
	cfg.website = ctx.Bool("website")
	cfg.templateDir = ctx.String("websiteTemplates")
	cfg.shutdownTimeout = ctx.Duration("shutdownTimeout")
	if cfg.shutdownTimeout <= 0 || cfg.shutdownTimeout > time.Minute {
		return errors.New("shutdownTimeout must be positive and at most one minute")
	}
	cfg.rewardStorage = db.RewardStorageOptions{Mode: db.RewardStorageMode(ctx.String("rewardStorageMode")), JournalMaxBytes: ctx.Uint64("rewardJournalMaxBytes"), JournalMaxEntries: ctx.Uint64("rewardJournalMaxEntries"), JournalTTL: ctx.Duration("rewardJournalTTL")}
	cfg.limits = network.ServerConfig{
		MaxConnections: ctx.Int("maxConnections"), HandshakeTimeout: ctx.Duration("handshakeTimeout"),
		ReadTimeout: ctx.Duration("readTimeout"), WriteTimeout: ctx.Duration("writeTimeout"),
		IdleTimeout: ctx.Duration("idleTimeout"), UserAreaTimeout: ctx.Duration("userAreaTimeout"),
		Mode: access.Mode(ctx.String("serverMode")), BindAddress: ctx.String("gameBind"), VPNInterface: ctx.String("closedVPNInterface"), VPNVerified: ctx.Bool("closedTransportVerified"),
	}
	if err := access.ValidateBind(cfg.limits.Mode, cfg.limits.BindAddress); err != nil {
		return err
	}
	if cfg.limits.Mode == access.Closed || cfg.limits.Mode == access.Experimental {
		if !cfg.limits.VPNVerified {
			return errors.New("closed mode requires explicit operator transport attestation")
		}
		if cfg.website || ctx.Bool("debug") {
			return errors.New("closed mode requires website and private legacy debug disabled")
		}
		directory, err := loadClosedParticipants(ctx.String("closedParticipants"))
		if err != nil {
			return err
		}
		cfg.limits.Identity = directory
		cfg.limits.AccessPolicy = access.ReadOnlyGroupPolicy{Directory: directory}
		if err := access.ValidateVPNInterface(cfg.limits.BindAddress, cfg.limits.VPNInterface, cfg.limits.VPNVerified); err != nil {
			return err
		}
	} else if ctx.String("closedParticipants") != "" || cfg.limits.VPNVerified || cfg.limits.VPNInterface != "" {
		return errors.New("closed settings require closed mode")
	}
	if cfg.limits.Mode == access.Experimental {
		if !ctx.Bool("ackDisposableTrial") || !ctx.Bool("ackUnprovenOrigin") || ctx.String("diagnosticsFile") == "" || cfg.rewardStorage.Mode != db.RewardModeNormal {
			return errors.New("experimental mode requires disposable/provenance acknowledgements, structured diagnostics and normal storage")
		}
		var plan rewardtest.Plan
		if rewardtest.ReadJSON(ctx.String("experimentalPlan"), &plan) != nil || plan.Validate() != nil {
			return errors.New("valid experimental plan required")
		}
		cfg.trialPlan = &plan
		cfg.reviewDir = ctx.String("experimentalReviewDir")
		if cfg.reviewDir == "" && plan.ApprovalMode() == rewardtest.Manual {
			return errors.New("new private review directory required")
		}
	} else if ctx.String("experimentalPlan") != "" || ctx.String("experimentalReviewDir") != "" || ctx.Bool("ackDisposableTrial") || ctx.Bool("ackUnprovenOrigin") {
		return errors.New("experimental flags cannot weaken another mode")
	}

	if cfg.webRootURL == webRootURLDefault && cfg.webPort != 80 {
		cfg.webRootURL += fmt.Sprintf(":%d", cfg.webPort)
	}

	if !strings.HasSuffix(cfg.webRootURL, "/") {
		cfg.webRootURL += "/"
	}
	return nil
}

func runWeb(ctx *cli.Context) (returnErr error) {
	var cfg webConfig
	if err := cfg.parse(ctx); err != nil {
		return cli.NewExitError(err.Error(), 1)
	}
	var diagnosticErr error
	cfg.diagnostics, diagnosticErr = configureDiagnostics(ctx)
	if diagnosticErr != nil {
		return cli.NewExitError("diagnostics setup failed", 1)
	}
	if cfg.diagnostics != nil {
		defer func() {
			done := make(chan struct{})
			go func() { finishDiagnostics(cfg.diagnostics); close(done) }()
			select {
			case <-done:
			case <-time.After(cfg.shutdownTimeout):
				log.Print("diagnostics shutdown deadline exceeded")
				returnErr = cli.NewExitError("diagnostics shutdown incomplete", 1)
			}
		}()
	}
	network.SetDebug(ctx.Bool("debug"))

	signalContext, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.Println("Starting")
	runtime, err := startWebRuntime(cfg)
	if err != nil {
		return cli.NewExitError("server startup failed: "+err.Error(), 1)
	}
	log.Println("Started")

	var serveErr error
	select {
	case <-signalContext.Done():
	case serveErr = <-runtime.failures:
	}
	log.Print("Stopping")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.shutdownTimeout)
	defer cancel()
	if err := runtime.Shutdown(shutdownCtx); err != nil {
		return cli.NewExitError("server shutdown incomplete", 1)
	}
	log.Print("Stopped")
	if serveErr != nil {
		return cli.NewExitError("server listener failed", 1)
	}
	return nil
}

func loadClosedParticipants(path string) (*access.Directory, error) {
	cfg, err := readParticipantConfig(path, false)
	if err != nil {
		return nil, err
	}
	if cfg.Transport != access.TransportDirect {
		return nil, errors.New("direct mode requires direct-VPN registry")
	}
	return access.NewDirectory(cfg.Participants)
}

type shutdownService interface{ Shutdown(context.Context) error }
type webRuntime struct {
	database                  db.Database
	game                      shutdownService
	website                   shutdownService
	gameListener, webListener net.Listener
	failures                  chan error
	closeDBOnce               sync.Once
	dbClosed                  chan struct{}
	dbCloseErr                error
}

func startWebRuntime(cfg webConfig) (runtime *webRuntime, err error) {
	r := &webRuntime{failures: make(chan error, 2), dbClosed: make(chan struct{})}
	defer func() {
		if err != nil {
			ctx, cancel := context.WithTimeout(context.Background(), cfg.shutdownTimeout)
			defer cancel()
			_ = r.Shutdown(ctx)
		}
	}()
	r.database, err = db.NewDatabaseWithOptions(cfg.databaseFile, cfg.rewardStorage)
	if err != nil {
		return nil, errors.New("database open failed")
	}
	srvConfig := cfg.limits
	srvConfig.Port, srvConfig.CertFile, srvConfig.KeyFile = cfg.gamePort, cfg.gameCertFile, cfg.gameKeyFile
	srvConfig.Diagnostics = cfg.diagnostics
	if cfg.trialPlan != nil {
		store, ok := r.database.(rewardtest.Store)
		if !ok {
			return nil, errors.New("experimental store unavailable")
		}
		directory, ok := srvConfig.Identity.(*access.Directory)
		if !ok {
			return nil, errors.New("experimental enrollment unavailable")
		}
		controller, e := rewardtest.NewController(*cfg.trialPlan, directory, store, cfg.reviewDir)
		if e != nil {
			return nil, e
		}
		srvConfig.Trial = controller
		srvConfig.AccessPolicy = controller
	}
	gameServer, e := network.NewServer(srvConfig, r.database)
	if e != nil {
		return nil, errors.New("game configuration or TLS failed")
	}
	r.game = gameServer
	r.gameListener, err = gameServer.Bind()
	if err != nil {
		return nil, errors.New("game bind failed")
	}
	var web *website.Website
	if cfg.website {
		web, err = website.NewWebsite(website.WebsiteConfig{RootURL: cfg.webRootURL, Port: cfg.webPort, TemplateDir: cfg.templateDir, AuthConfig: website.AuthConfig{SteamKey: cfg.webSteamKey}}, r.database)
		if err != nil {
			return nil, err
		}
		r.website = web
		r.webListener, err = web.Bind()
		if err != nil {
			return nil, errors.New("website bind failed")
		}
	}
	// No Serve goroutine begins until every requested listener is bound.
	go func() { r.failures <- gameServer.Serve(r.gameListener) }()
	if web != nil {
		go func() { r.failures <- web.Serve(r.webListener) }()
	}
	return r, nil
}

func (r *webRuntime) Shutdown(ctx context.Context) error {
	if ctx == nil {
		return errors.New("shutdown context required")
	}
	if r.gameListener != nil {
		_ = r.gameListener.Close()
	}
	if r.webListener != nil {
		_ = r.webListener.Close()
	}
	// Request every drain concurrently. DB must stay open if any handler remains.
	services := []shutdownService{}
	if r.game != nil {
		services = append(services, r.game)
	}
	if r.website != nil {
		services = append(services, r.website)
	}
	done := make(chan error, len(services))
	for _, service := range services {
		go func(s shutdownService) { done <- s.Shutdown(ctx) }(service)
	}
	for range services {
		select {
		case err := <-done:
			if err != nil {
				return err
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	r.closeDBOnce.Do(func() {
		go func() {
			if r.database != nil {
				r.dbCloseErr = r.database.Close()
			}
			close(r.dbClosed)
		}()
	})
	select {
	case <-r.dbClosed:
		return r.dbCloseErr
	case <-ctx.Done():
		return ctx.Err()
	}
}

package website

import (
	"context"
	"errors"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"path/filepath"
	"sync"
	"time"

	"github.com/atvaark/dragons-dogma-server/modules/auth"
)

type Website struct {
	server       *http.Server
	mutex        sync.Mutex
	closing      bool
	workers      sync.WaitGroup
	shutdownOnce sync.Once
	drained      chan struct{}
}

type AuthConfig struct {
	SteamKey string
}

type WebsiteConfig struct {
	RootURL     string
	Port        int
	AuthConfig  AuthConfig
	TemplateDir string
}

func NewWebsite(cfg WebsiteConfig, database auth.Database) (*Website, error) {
	if cfg.Port < 0 || cfg.Port > 65535 {
		return nil, errors.New("invalid website port")
	}
	if cfg.TemplateDir == "" {
		cfg.TemplateDir = "templates"
	}
	homeTemplate, err := template.New("home.tmpl").ParseFiles(filepath.Join(cfg.TemplateDir, "home.tmpl"))
	if err != nil {
		return nil, errors.New("website home template unavailable")
	}
	loginTemplate, err := template.New("login.tmpl").ParseFiles(filepath.Join(cfg.TemplateDir, "login.tmpl"))
	if err != nil {
		return nil, errors.New("website login template unavailable")
	}
	sessionHandler := auth.NewSessionHandler(database)
	authHandler := auth.NewAuthHandler(cfg.RootURL, "/login/", cfg.AuthConfig.SteamKey)
	homeHandler := &homeHandler{cfg.RootURL, "/", sessionHandler, homeTemplate}
	loginHandler := &loginHandler{cfg.RootURL, "/login/", sessionHandler, authHandler, loginTemplate}

	mux := http.NewServeMux()
	mux.HandleFunc(homeHandler.path, homeHandler.handle)
	mux.HandleFunc(loginHandler.path, loginHandler.handle)

	srv := &http.Server{
		Addr:              fmt.Sprintf("127.0.0.1:%d", cfg.Port),
		Handler:           mux,
		ReadHeaderTimeout: 30 * time.Second, ReadTimeout: 2 * time.Minute, WriteTimeout: 2 * time.Minute, IdleTimeout: 10 * time.Minute,
	}

	w := &Website{server: srv, drained: make(chan struct{})}
	srv.Handler = http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		w.mutex.Lock()
		if w.closing {
			w.mutex.Unlock()
			http.Error(writer, "stopping", http.StatusServiceUnavailable)
			return
		}
		w.workers.Add(1)
		w.mutex.Unlock()
		defer w.workers.Done()
		mux.ServeHTTP(writer, request)
	})
	return w, nil
}

func (w *Website) ListenAndServe() error {
	l, err := w.Bind()
	if err != nil {
		return err
	}
	return w.Serve(l)
}

func (w *Website) Bind() (net.Listener, error) {
	w.mutex.Lock()
	closed := w.closing
	w.mutex.Unlock()
	if closed {
		return nil, errors.New("website closed")
	}
	return net.Listen("tcp", w.server.Addr)
}
func (w *Website) Serve(l net.Listener) error {
	err := w.server.Serve(l)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
func (w *Website) Shutdown(ctx context.Context) error {
	if ctx == nil {
		return errors.New("shutdown context required")
	}
	w.shutdownOnce.Do(func() {
		w.mutex.Lock()
		w.closing = true
		w.mutex.Unlock()
		go func() {
			if err := w.server.Shutdown(ctx); err != nil {
				_ = w.server.Close()
			}
			w.workers.Wait()
			close(w.drained)
		}()
	})
	select {
	case <-w.drained:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (w *Website) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := w.Shutdown(ctx)
	if err != nil {
		return err
	}

	return nil
}

type rootModel struct {
	RootURL string
}

type homeHandler struct {
	rootURL        string
	path           string
	sessionHandler *auth.SessionHandler
	template       *template.Template
}

type homeModel struct {
	rootModel
	PersonaName string
	LoggedIn    bool
}

func (h *homeHandler) handle(w http.ResponseWriter, r *http.Request) {
	user, _ := h.sessionHandler.GetSessionCookie(w, r)

	var model homeModel
	model.RootURL = h.rootURL

	if user != nil {
		model.PersonaName = user.PersonaName
		model.LoggedIn = true
	}

	h.template.Execute(w, model)
}

type loginHandler struct {
	rootURL        string
	path           string
	sessionHandler *auth.SessionHandler
	authHandler    *auth.AuthHandler
	template       *template.Template
}

type loginModel struct {
	rootModel
	PersonaName string
	Error       string
}

func (h *loginHandler) handle(w http.ResponseWriter, r *http.Request) {
	var err error
	user, loggedIn := h.sessionHandler.GetSessionCookie(w, r)
	if !loggedIn {
		user, err = h.authHandler.Handle(w, r)
		if _, redirect := err.(*auth.Redirect); redirect {
			return
		}

		if err == nil {
			h.sessionHandler.SetSessionCookie(w, user)
		}
	}

	var model loginModel
	model.RootURL = h.rootURL

	if user != nil {
		model.PersonaName = user.PersonaName
	}

	if err != nil {
		model.Error = err.Error()
	}

	h.template.Execute(w, model)
}

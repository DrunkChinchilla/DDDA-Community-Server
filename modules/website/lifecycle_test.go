package website

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWebsiteOptionalTemplatesLoopbackAndShutdown(t *testing.T) {
	if _, err := NewWebsite(WebsiteConfig{TemplateDir: filepath.Join(t.TempDir(), "missing")}, nil); err == nil {
		t.Fatal("missing templates accepted")
	}
	dir := t.TempDir()
	for _, name := range []string{"home.tmpl", "login.tmpl"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("synthetic {{.RootURL}}"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	w, err := NewWebsite(WebsiteConfig{TemplateDir: dir, RootURL: "http://localhost/"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := w.Bind()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(listener.Addr().String(), "127.0.0.1:") {
		t.Fatal("website escaped loopback")
	}
	served := make(chan error, 1)
	go func() { served <- w.Serve(listener) }()
	client := http.Client{Timeout: time.Second}
	response, err := client.Get("http://" + listener.Addr().String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != 200 || !strings.Contains(string(body), "synthetic") {
		t.Fatal("local website failed")
	}
	if w.Shutdown(nil) == nil {
		t.Fatal("nil shutdown context accepted")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := w.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-served; err != nil {
		t.Fatal(err)
	}
	if l, err := w.Bind(); err == nil {
		l.Close()
		t.Fatal("website rebound after shutdown")
	}
}

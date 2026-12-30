//go:build diagnostics

package main

import (
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strconv"
	"time"

	"github.com/atvaark/dragons-dogma-server/internal/localfault"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:12501", "Loopback frontend")
	backend := flag.String("backend", "127.0.0.1:12511", "Loopback diagnostic server")
	certFile := flag.String("cert", "", "Frontend test certificate")
	keyFile := flag.String("key", "", "Frontend test private key file; never logged")
	rootFile := flag.String("roots", "", "Backend trust PEM")
	serverName := flag.String("backendServerName", "localhost", "Expected backend certificate name")
	abort := flag.Bool("abortWriteFooterOnce", false, "Drop one scoped write footer before backend forwarding")
	hold := flag.Bool("holdAfterFault", false, "Keep scoped automatic retries blocked until proxy restart")
	target := flag.String("target", "", "Optional hexadecimal target scope")
	flag.Parse()
	cert, err := tls.LoadX509KeyPair(*certFile, *keyFile)
	if err != nil {
		log.Fatal("cannot load local TLS test certificate/key")
	}
	pem, err := os.ReadFile(*rootFile)
	if err != nil {
		log.Fatal("cannot read backend trust roots")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		log.Fatal("invalid backend trust PEM")
	}
	cfg := localfault.Config{Listen: *listen, Backend: *backend, Certificate: cert, Roots: roots, BackendServerName: *serverName, AbortWriteFooterOnce: *abort, HoldAfterFault: *hold, OnFault: func() {
		fmt.Printf("time_utc=%s fault=write_footer_dropped_before_backend_forward\n", time.Now().UTC().Format(time.RFC3339Nano))
	}}
	if *target != "" {
		id, err := strconv.ParseUint(*target, 16, 64)
		if err != nil {
			log.Fatal("invalid hexadecimal target scope")
		}
		cfg.TargetFilter = &id
	}
	p, err := localfault.New(cfg)
	if err != nil {
		log.Fatal(err)
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt)
	defer signal.Stop(signals)
	go func() { <-signals; p.Close() }()
	if err := p.ListenAndServe(); err != nil {
		log.Fatal("local proxy stopped with a transport error")
	}
}

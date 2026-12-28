package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"time"

	"kasauti/internal/auditlog"
	"kasauti/internal/control"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8080", "listen address (must be 127.0.0.1)")
	logPath := flag.String("log", "kasauti.jsonl", "append-only audit log path")
	verifyLog := flag.String("verify-log", "", "verify hash-chained JSONL log file and exit")
	flag.Parse()

	if *verifyLog != "" {
		count, err := auditlog.VerifyFile(*verifyLog)
		if err != nil {
			fmt.Fprintf(os.Stderr, "VERIFY FAILED: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("VERIFY OK: %d entries\n", count)
		return
	}

	if err := control.RequireLocalhostAddr(*addr); err != nil {
		fmt.Fprintf(os.Stderr, "invalid addr: %v\n", err)
		os.Exit(1)
	}

	hub, err := New(*logPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "init hub: %v\n", err)
		os.Exit(1)
	}
	defer hub.Close()

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen %s: %v\n", *addr, err)
		os.Exit(1)
	}

	// Print startup details once (token is never written to the audit log).
	fmt.Printf("HUB_URL=http://%s\n", ln.Addr().String())
	fmt.Printf("OPERATOR_TOKEN=%s\n", hub.OperatorToken())
	fmt.Printf("HUB_KEY_ID=%s\n", hub.HubKeyID())
	fmt.Printf("HUB_PUBLIC_KEY=%s\n", hub.HubPublicKeyB64())
	_ = os.Stdout.Sync()

	srv := &http.Server{
		Handler:           control.RequireLocalhostHost(hub.Handler()),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      0, // Keep SSE streams alive.
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	slog.Info("kasauti hub listening", "addr", ln.Addr().String(), "log", *logPath)
	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		fmt.Fprintf(os.Stderr, "serve: %v\n", err)
		os.Exit(1)
	}
}

package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/sharan/aiops-engine/ingest/internal/config"
	"github.com/sharan/aiops-engine/ingest/internal/httpapi"
	"github.com/sharan/aiops-engine/ingest/internal/natsbus"
	"github.com/sharan/aiops-engine/ingest/internal/store"
)

func main() {
	if err := run(); err != nil {
		log.Fatalf("ingest fatal error: %v", err)
	}
}

func run() error {
	cfg := config.Load()

	// Listen for Ctrl+C (SIGINT) or container stop (SIGTERM).
	rootCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Give Postgres and NATS up to 10s to connect at startup.
	startupCtx, cancelStartup := context.WithTimeout(rootCtx, 10*time.Second)
	defer cancelStartup()

	st, err := store.Connect(startupCtx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer st.Close()

	bus, err := natsbus.Connect(startupCtx, cfg.NATSURL)
	if err != nil {
		return err
	}
	defer bus.Close()

	apiServer := httpapi.NewServer(st, bus, cfg.AlertmanagerBearerToken)
	httpSrv := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           apiServer.NewRouter(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("aiops-ingest listening on :%s", cfg.Port)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		if err != nil {
			return err
		}
	case <-rootCtx.Done():
		log.Println("shutdown signal received, draining HTTP server...")
	}

	// Allow up to 10s for in-flight requests to finish cleanly.
	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelShutdown()

	if err := httpSrv.Shutdown(shutdownCtx); err != nil {
		return err
	}
	log.Println("aiops-ingest stopped cleanly")
	return nil
}


package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/quantbooklabs/registry/internal/blob"
	"github.com/quantbooklabs/registry/internal/server"
	"github.com/quantbooklabs/registry/internal/store"
)

func init() {
	register(command{"serve", "run the registry HTTP server", runServe})
}

func runServe(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	cfgPath := fs.String("config", "registry.yml", "path to registry.yml (missing file = defaults)")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	var cfg server.Config
	if _, err := os.Stat(*cfgPath); err == nil {
		cfg, err = server.LoadConfig(*cfgPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 1
		}
	} else if !errors.Is(err, os.ErrNotExist) || fs.Lookup("config").Value.String() != "registry.yml" {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	} else if err := cfg.Defaults(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}

	logger := log.New(os.Stderr, "registry: ", log.LstdFlags)
	bs, err := blob.Open(filepath.Join(cfg.DataDir, "blobs"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	st, err := store.Open(filepath.Join(cfg.DataDir, "meta"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	defer st.Close()

	api := server.New(cfg, st, bs, logger)
	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           api,
		ReadHeaderTimeout: 10 * time.Second, // no overall read timeout: uploads can be large
		IdleTimeout:       2 * time.Minute,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	api.RunScheduled(ctx)
	errc := make(chan error, 1)
	go func() {
		logger.Printf("listening on %s (data_dir=%s review=%s)", cfg.Listen, cfg.DataDir, cfg.Review)
		if cfg.TLSCert != "" {
			errc <- srv.ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey)
		} else {
			errc <- srv.ListenAndServe()
		}
	}()
	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 1
		}
	case <-ctx.Done():
		logger.Printf("shutting down")
		sctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		srv.Shutdown(sctx)
	}
	return 0
}

// Le Videur — the bouncer: time-boxed, audited firewall openings behind an
// API. A client names a GATE its policy allows; it receives a lease that
// expires by itself, and the firewalls are made to match the live leases on
// every pass.
//
// The product knows nothing about any particular network. Gates, policies,
// backends, verifiers and the deny list all come from the operator's config.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
	_ "time/tzdata"

	"github.com/tomblancdev/videur/internal/auth"
	"github.com/tomblancdev/videur/internal/config"
	"github.com/tomblancdev/videur/internal/engine"
	"github.com/tomblancdev/videur/internal/store"
	"github.com/tomblancdev/videur/internal/web"
)

// set by -ldflags "-X main.version=..."
var version = "dev"

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil)).With("service", "videur")
	slog.SetDefault(logger)
	if err := run(logger); err != nil {
		logger.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	path := os.Getenv("VIDEUR_CONFIG")
	if path == "" {
		path = "/etc/videur/config.yaml"
	}
	// A config whose gates touch the deny list does not start a degraded
	// bouncer — it does not start one at all. The first of the three places
	// that rule is evaluated.
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	if v := os.Getenv("VIDEUR_LISTEN"); v != "" {
		cfg.Listen = v
	}
	if v := os.Getenv("VIDEUR_DATA_DIR"); v != "" {
		cfg.DataDir = v
	}
	if loc, err := time.LoadLocation(cfg.TZ); err == nil {
		time.Local = loc
	}

	st, err := store.Open(cfg.DataDir)
	if err != nil {
		return err
	}
	eng, err := engine.New(cfg, st, logger)
	if err != nil {
		return err
	}
	a, err := auth.New(cfg.Auth)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// The first pass happens inside Run, before the ticker: live leases are
	// re-applied at start, so a restart neither forgets a door it opened nor
	// leaves one open that it no longer knows about.
	go eng.Run(ctx)

	srv := web.New(version, logger, cfg, st, eng, a)
	hs := &http.Server{Addr: cfg.Listen, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = hs.Shutdown(shutdown)
	}()

	logger.Info("on duty", "addr", cfg.Listen, "version", version,
		"gates", len(cfg.Gates), "backends", len(cfg.Backends),
		"verifiers", len(cfg.Verifiers), "clients", a.Tokens(),
		"interval", cfg.Interval.D().String())

	if err := hs.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	logger.Info("off duty")
	return nil
}

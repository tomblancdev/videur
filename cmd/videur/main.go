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
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sort"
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

// describe prints the enforced shape of a valid config: the gates, their
// ceilings, and — for each — whether anything could close it if this program
// died. Read it in a converge's output and you have seen what will be true.
func describe(cfg *config.Config, path string) error {
	fmt.Printf("%s: valid — %d gate(s), %d backend(s), %d verifier(s), %d polic(ies)\n",
		path, len(cfg.Gates), len(cfg.Backends), len(cfg.Verifiers), len(cfg.Policies))
	names := make([]string, 0, len(cfg.Gates))
	for n := range cfg.Gates {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		g := cfg.Gates[n]
		deadman := "none declared"
		for _, s := range g.Sets {
			if cfg.Backends[s.Backend].CarriesExpiry() {
				deadman = s.Backend + "/" + s.Set + " carries the expiry"
				break
			}
		}
		binding := "no binding required"
		if g.Binding != "" {
			binding = "binding via " + g.Binding
		}
		fmt.Printf("  %-20s -> %s %v\n      from %v, max %s, %s, backstop: %s\n",
			n, g.Target, g.Ports, g.Sources, g.MaxDuration.D(), binding, deadman)
	}
	return nil
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil)).With("service", "videur")
	slog.SetDefault(logger)
	if err := run(logger); err != nil {
		logger.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	// -check loads and validates a config, prints what it would enforce, and
	// exits. It exists so that an operator's converge can refuse a bad gate
	// BEFORE installing it, using this program's own rules rather than a
	// reimplementation of them in whatever templating language rendered the
	// file — the two would drift, and the one that drifts is the guardrail.
	check := flag.Bool("check", false, "validate the config, print what it would enforce, and exit")
	flag.Parse()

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
	if *check {
		return describe(cfg, path)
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

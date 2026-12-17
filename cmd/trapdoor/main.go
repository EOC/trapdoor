// Command trapdoor runs the deception sidecar and its operator CLI.
//
//	trapdoor serve          -config trapdoor.yaml
//	trapdoor bans list      -config trapdoor.yaml [-all]
//	trapdoor bans clear     -config trapdoor.yaml <cidr>
//	trapdoor events tail    -config trapdoor.yaml [-n 50] [-f]
//	trapdoor bypass-header  -config trapdoor.yaml -host app.example.com
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/example/trapdoor/internal/bypass"
	"github.com/example/trapdoor/internal/clientip"
	"github.com/example/trapdoor/internal/cloudflare"
	"github.com/example/trapdoor/internal/config"
	"github.com/example/trapdoor/internal/decoy"
	edgeproxy "github.com/example/trapdoor/internal/edge"
	"github.com/example/trapdoor/internal/metrics"
	"github.com/example/trapdoor/internal/policy"
	"github.com/example/trapdoor/internal/reaper"
	"github.com/example/trapdoor/internal/store"
	"github.com/example/trapdoor/internal/tarpit"
	"github.com/example/trapdoor/web"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "trapdoor:", err)
		os.Exit(1)
	}
}

func usage() error {
	return errors.New("usage: trapdoor serve | bans list | bans clear <cidr> | events tail | bypass-header (each takes -config)")
}

func run(args []string) error {
	if len(args) == 0 {
		return usage()
	}
	cmd, args := args[0], args[1:]
	if (cmd == "bans" || cmd == "events") && len(args) > 0 {
		cmd, args = cmd+" "+args[0], args[1:]
	}
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	cfgPath := fs.String("config", "trapdoor.yaml", "config file")
	switch cmd {
	case "serve":
		fs.Parse(args)
		return serve(*cfgPath)
	case "bans list":
		all := fs.Bool("all", false, "include expired/cleared")
		fs.Parse(args)
		return withStore(*cfgPath, func(_ *config.Config, s *store.Store) error { return bansList(s, *all) })
	case "bans clear":
		fs.Parse(args)
		if fs.NArg() != 1 {
			return errors.New("usage: trapdoor bans clear -config FILE <ip-or-cidr>")
		}
		return withStore(*cfgPath, func(c *config.Config, s *store.Store) error { return bansClear(c, s, fs.Arg(0)) })
	case "events tail":
		n := fs.Int("n", 50, "events to show")
		follow := fs.Bool("f", false, "follow")
		fs.Parse(args)
		return withStore(*cfgPath, func(_ *config.Config, s *store.Store) error { return eventsTail(s, *n, *follow) })
	case "bypass-header":
		host := fs.String("host", "", "Host the scanner will target")
		fs.Parse(args)
		cfg, err := config.Load(*cfgPath)
		if err != nil {
			return err
		}
		if *host == "" {
			return errors.New("-host is required")
		}
		// Valid for bypass.max_age; regenerate per scan (or sign in the scanner itself).
		fmt.Printf("%s: %s\n", bypass.Header, bypass.Sign(cfg.BypassSecret, *host, time.Now()))
		return nil
	default:
		return usage()
	}
}

func serve(cfgPath string) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	s, err := store.Open(cfg.DBPath)
	if err != nil {
		return err
	}
	defer s.Close()
	m := metrics.New()

	var edge cloudflare.Edge
	if cfg.Cloudflare.Enabled {
		edge = cloudflare.New(cfg.CFAPIToken, cfg.Cloudflare.AccountID, cfg.Cloudflare.ListID, cfg.Cloudflare.KVNamespaceID)
	} else {
		if cfg.Edge.Upstream == "" {
			log.Warn("cloudflare disabled and no edge.upstream: nothing is enforced at the edge")
		}
		edge = cloudflare.NewFake()
	}
	rp := &reaper.Reaper{Store: s, Edge: edge, M: m, Log: log, Interval: cfg.SyncInterval, Now: time.Now}
	pol := policy.New(s, policy.Config{
		Enforce: cfg.Enforce, TarpitTTL: cfg.Tarpit.TTL, BanBase: cfg.Ban.BaseTTL, BanMax: cfg.Ban.MaxTTL,
	}, time.Now, rp.Nudge)
	h := &decoy.Handler{
		Cfg: cfg, Policy: pol, Store: s, M: m, Log: log, Now: time.Now,
		Tarpit: tarpit.New(cfg.Tarpit.MaxConcurrent, cfg.Tarpit.MinDelay, cfg.Tarpit.MaxDelay, m.TarpitHeld, m.TarpitOverflow),
	}

	var front http.Handler = h
	if cfg.Edge.Upstream != "" {
		px, err := edgeproxy.New(cfg, h, s, web.DecoyClientJS, log, time.Now)
		if err != nil {
			return err
		}
		front = px
		log.Info("local edge mode: proxying clean traffic", "upstream", cfg.Edge.Upstream, "inject_script", cfg.Edge.InjectScript)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go rp.Run(ctx)

	srv := &http.Server{
		Addr: cfg.Listen, Handler: front,
		ReadHeaderTimeout: 10 * time.Second,
		// Must exceed the tarpit's max delay or held responses get cut.
		WriteTimeout:   cfg.Tarpit.MaxDelay + 15*time.Second,
		IdleTimeout:    60 * time.Second,
		MaxHeaderBytes: 32 << 10,
	}
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(m.Registry, promhttp.HandlerOpts{}))
	msrv := &http.Server{Addr: cfg.MetricsListen, Handler: mux, ReadHeaderTimeout: 5 * time.Second}

	errc := make(chan error, 2)
	go func() { errc <- srv.ListenAndServe() }()
	go func() { errc <- msrv.ListenAndServe() }()
	log.Info("trapdoor serving", "listen", cfg.Listen, "metrics", cfg.MetricsListen,
		"enforce", cfg.Enforce, "cloudflare", cfg.Cloudflare.Enabled, "decoys", len(cfg.Decoys))

	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	srv.Shutdown(shutdownCtx)
	msrv.Shutdown(shutdownCtx)
	return nil
}

// withStore opens the store named in the config. It validates the full
// config (secrets included), so run the CLI with the sidecar's environment.
func withStore(cfgPath string, fn func(*config.Config, *store.Store) error) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	s, err := store.Open(cfg.DBPath)
	if err != nil {
		return err
	}
	defer s.Close()
	return fn(cfg, s)
}

func bansList(s *store.Store, all bool) error {
	states := []store.State{store.StateBan, store.StateTarpit}
	if all {
		states = nil
	}
	offs, err := s.ListOffenders(context.Background(), states...)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "CIDR\tSTATE\tTIER\tBANS\tEXPIRES\tREMAINING\tPOOL\tEDGE")
	now := time.Now()
	for _, o := range offs {
		edge := "synced"
		if o.NeedsSync() {
			edge = "pending"
		}
		rem := "-"
		if o.State.Active() {
			rem = o.ExpiresAt.Sub(now).Round(time.Minute).String()
		}
		fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%s\t%s\t%s\t%s\n", o.CIDR, o.State, o.TierMax, o.Bans,
			o.ExpiresAt.UTC().Format(time.RFC3339), rem, o.PoolID, edge)
	}
	return tw.Flush()
}

func bansClear(cfg *config.Config, s *store.Store, arg string) error {
	key, err := parseKey(arg)
	if err != nil {
		return err
	}
	if err := s.Clear(context.Background(), key.String(), time.Now()); err != nil {
		return fmt.Errorf("clear %s: %w", key, err)
	}
	if cfg.Edge.Upstream != "" {
		fmt.Printf("cleared %s (local edge mode: effective immediately)\n", key)
	} else {
		fmt.Printf("cleared %s; the running sidecar removes it from Cloudflare on its next sync pass\n", key)
	}
	return nil
}

func parseKey(arg string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(arg); err == nil {
		return clientip.Key(p.Addr()), nil
	}
	a, err := netip.ParseAddr(arg)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("not an IP or CIDR: %q", arg)
	}
	return clientip.Key(a), nil
}

func eventsTail(s *store.Store, n int, follow bool) error {
	ctx := context.Background()
	after, err := s.LastEventID(ctx, n)
	if err != nil {
		return err
	}
	for {
		evs, err := s.Events(ctx, after, 500)
		if err != nil {
			return err
		}
		for _, e := range evs {
			bp := ""
			if e.Bypass {
				bp = " [bypass]"
			}
			fmt.Printf("%s  %-18s t%d %-12s %s%s%s %s\n", e.TS.UTC().Format(time.RFC3339), e.CIDR, e.Tier,
				e.Action, e.Host, e.Path, bp, e.Detail)
			after = e.ID
		}
		if !follow {
			return nil
		}
		time.Sleep(time.Second)
	}
}

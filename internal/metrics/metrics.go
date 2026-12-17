// Package metrics exposes Prometheus series. Alert on these yourself, e.g.
//
//	increase(trapdoor_requests_total{tier="2"}[5m]) > 0      # JS-bundle decoy hit
//	increase(trapdoor_canary_reuse_total[5m]) > 0            # tier 3
//	increase(trapdoor_edge_sync_errors_total[15m]) > 0       # bans not reaching Cloudflare
package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
)

type Metrics struct {
	Registry       *prometheus.Registry
	Requests       *prometheus.CounterVec // tier, action
	CanaryIssued   *prometheus.CounterVec // kind
	CanaryReuse    prometheus.Counter
	TarpitHeld     prometheus.Gauge
	TarpitOverflow prometheus.Counter
	EdgeSync       *prometheus.CounterVec // op
	EdgeSyncErrors *prometheus.CounterVec // op
	Untrusted      prometheus.Counter
	ActiveBans     prometheus.Gauge
	ActiveTarpits  prometheus.Gauge
}

func New() *Metrics {
	r := prometheus.NewRegistry()
	r.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	m := &Metrics{
		Registry: r,
		Requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "trapdoor_requests_total", Help: "Requests handled by tier and action.",
		}, []string{"tier", "action"}),
		CanaryIssued: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "trapdoor_canary_issued_total", Help: "Canary credentials handed out.",
		}, []string{"kind"}),
		CanaryReuse: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "trapdoor_canary_reuse_total", Help: "Requests presenting a valid planted canary.",
		}),
		TarpitHeld: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "trapdoor_tarpit_held", Help: "Connections currently held in the tarpit.",
		}),
		TarpitOverflow: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "trapdoor_tarpit_overflow_total", Help: "Tarpit responses served immediately because the cap was reached.",
		}),
		EdgeSync: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "trapdoor_edge_sync_total", Help: "Successful Cloudflare writes.",
		}, []string{"op"}),
		EdgeSyncErrors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "trapdoor_edge_sync_errors_total", Help: "Failed Cloudflare writes (retried next sync).",
		}, []string{"op"}),
		Untrusted: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "trapdoor_untrusted_requests_total", Help: "Requests rejected for missing edge secret or untrusted peer.",
		}),
		ActiveBans: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "trapdoor_active_bans", Help: "Offenders currently banned.",
		}),
		ActiveTarpits: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "trapdoor_active_tarpits", Help: "Offenders currently tarpitted.",
		}),
	}
	r.MustRegister(m.Requests, m.CanaryIssued, m.CanaryReuse, m.TarpitHeld, m.TarpitOverflow,
		m.EdgeSync, m.EdgeSyncErrors, m.Untrusted, m.ActiveBans, m.ActiveTarpits)
	return m
}

// Copyright 2026 Raphael Seebacher
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package main

import (
	"context"
	"errors"
	"fmt"
	"html"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/alecthomas/kingpin/v2"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors/version"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/prometheus/exporter-toolkit/web"
	"github.com/prometheus/exporter-toolkit/web/kingpinflag"

	"github.com/raphaelthomas/ssh_transport_exporter/internal/buildinfo"
	"github.com/raphaelthomas/ssh_transport_exporter/internal/config"
	"github.com/raphaelthomas/ssh_transport_exporter/internal/fdlimit"
	"github.com/raphaelthomas/ssh_transport_exporter/internal/probehttp"
)

type flags struct {
	Web                *web.FlagConfig
	LogLevel           slog.Level
	ConfigFile         string
	CheckConfig        bool
	ProbeTimeout       time.Duration
	MaxConcurrentProbe int
}

func parseFlags(args []string) *flags {
	app := kingpin.New("ssh_transport_exporter", "")
	app.Version(buildinfo.Version)
	app.HelpFlag.Short('h')

	const envPrefix = "SSH_TRANSPORT_EXPORTER_"

	f := &flags{Web: kingpinflag.AddFlags(app, ":10022")}
	app.GetFlag("web.listen-address").Envar(envPrefix + "LISTEN_ADDRESS")
	app.GetFlag("web.config.file").Envar(envPrefix + "WEB_CONFIG_FILE")

	logLevelFlag := app.Flag("log.level", "Log level (debug, info, warn, error)").
		Default("info").
		Envar(envPrefix+"LOG_LEVEL").
		Enum("debug", "info", "warn", "error")

	app.Flag("config.file", "Path to the exporter's YAML config file with module definitions").
		Default("ssh_transport_exporter.yaml").
		Envar(envPrefix + "CONFIG_FILE").
		StringVar(&f.ConfigFile)

	app.Flag("config.check", "Validate the config file and exit.").
		BoolVar(&f.CheckConfig)

	app.Flag("probe.timeout", "Hard upper bound for a single probe; Prometheus scrape timeout may shorten it.").
		Default("5s").
		Envar(envPrefix + "PROBE_TIMEOUT").
		DurationVar(&f.ProbeTimeout)

	app.Flag("probe.max-concurrent", "Maximum probes running at once; further requests get 503 rather than queueing. 0 disables the limit.").
		Default("500").
		Envar(envPrefix + "PROBE_MAX_CONCURRENT").
		IntVar(&f.MaxConcurrentProbe)

	kingpin.MustParse(app.Parse(args))
	if err := f.validate(); err != nil {
		app.Fatalf("%s", err)
	}

	_ = f.LogLevel.UnmarshalText([]byte(*logLevelFlag))
	return f
}

func (f *flags) validate() error {
	if f.ProbeTimeout <= 0 {
		return fmt.Errorf("--probe.timeout must be positive, got %s", f.ProbeTimeout)
	}
	if f.MaxConcurrentProbe < 0 {
		return fmt.Errorf("--probe.max-concurrent must be 0 (no limit) or positive, got %d", f.MaxConcurrentProbe)
	}
	return nil
}

// checkConfig finishes --config.check once the module config has loaded.
func checkConfig(logger *slog.Logger, f *flags, moduleCount int) error {
	if err := web.Validate(*f.Web.WebConfigFile); err != nil {
		return err
	}
	logger.Info("config OK", "path", f.ConfigFile, "web_config_file", *f.Web.WebConfigFile, "module_count", moduleCount)
	return nil
}

// configReloadMetrics makes a failed reload, which keeps the previous config,
// visible beyond the log.
type configReloadMetrics struct {
	successful prometheus.Gauge
	timestamp  prometheus.Gauge
}

func newConfigReloadMetrics() configReloadMetrics {
	return configReloadMetrics{
		successful: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: "ssh_transport_exporter",
			Name:      "config_last_reload_successful",
			Help:      "Whether the most recent configuration load succeeded. 0 means the exporter is still serving the previously loaded configuration.",
		}),
		timestamp: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: "ssh_transport_exporter",
			Name:      "config_last_reload_success_timestamp_seconds",
			Help:      "Unix timestamp of the most recent successful configuration load.",
		}),
	}
}

func (m configReloadMetrics) record(err error) {
	if err != nil {
		m.successful.Set(0)
		return
	}
	m.successful.Set(1)
	m.timestamp.SetToCurrentTime()
}

var knownHostsLinesDesc = prometheus.NewDesc(
	"ssh_transport_exporter_known_hosts_lines",
	"Lines in a known_hosts file at the most recent successful configuration load, by whether they parsed. Blank and comment lines are not counted.",
	[]string{"file", "state"}, nil,
)

// knownHostsLinesCollector reports the known_hosts files of the live config.
type knownHostsLinesCollector struct {
	live *atomic.Pointer[map[string]config.Module]
}

func (c knownHostsLinesCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- knownHostsLinesDesc
}

func (c knownHostsLinesCollector) Collect(ch chan<- prometheus.Metric) {
	seen := make(map[string]bool)
	for _, mod := range *c.live.Load() {
		for _, f := range mod.KnownHostsFiles {
			if seen[f.Name] {
				continue
			}
			seen[f.Name] = true
			ch <- prometheus.MustNewConstMetric(knownHostsLinesDesc, prometheus.GaugeValue, float64(f.Valid), f.Name, "valid")
			ch <- prometheus.MustNewConstMetric(knownHostsLinesDesc, prometheus.GaugeValue, float64(len(f.Invalid)), f.Name, "invalid")
		}
	}
}

// reloader swaps in a freshly loaded config on SIGHUP and POST /-/reload.
type reloader struct {
	logger     *slog.Logger
	configFile string
	live       *atomic.Pointer[map[string]config.Module]
	metrics    configReloadMetrics

	// mu serializes reloads, so an older config never replaces a newer one.
	mu sync.Mutex
}

func (rl *reloader) reload() error {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	modules, err := config.Load(rl.configFile, rl.logger)
	rl.metrics.record(err)
	if err != nil {
		rl.logger.Error("config reload failed, keeping previous config", "path", rl.configFile, "error", err)
		return err
	}
	rl.live.Store(&modules)
	rl.logger.Info("config reloaded", "module_count", len(modules))
	return nil
}

func (rl *reloader) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	rl.logger.Info("received reload request, reloading config")
	if err := rl.reload(); err != nil {
		http.Error(w, "config reload failed, keeping previous config", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("OK\n"))
}

var landingPage = fmt.Sprintf(`<html>
<head><title>SSH Transport Exporter</title></head>
<body>
<h1>SSH Transport Exporter</h1>
<p>Version <code>%s</code>, <a href="https://github.com/raphaelthomas/ssh_transport_exporter">source and documentation</a>.</p>
<p><a href="/metrics"><code>/metrics</code></a> exposes the exporter's own metrics.</p>
<p><code>/probe?target=&lt;host&gt;&amp;module=&lt;module&gt;</code> runs a probe and returns its result.</p>
<p><a href="/config"><code>/config</code></a> shows the configuration the exporter probes with.</p>
</body>
</html>
`, html.EscapeString(buildinfo.Version))

func landingPageHandler(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(landingPage))
}

// configHandler serves the live modules as a config file.
func configHandler(live *atomic.Pointer[map[string]config.Module], logger *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		body, err := config.Marshal(*live.Load())
		if err != nil {
			logger.Error("marshaling config failed", "error", err)
			http.Error(w, "marshaling config failed", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write(body)
	}
}

func addLifecycleHandlers(mux *http.ServeMux, rl *reloader) {
	// The listener only opens once the config has loaded, and a failed reload
	// keeps the previous one, so the exporter is ready whenever it is healthy.
	mux.HandleFunc("GET /-/healthy", healthHandler)
	mux.HandleFunc("GET /-/ready", healthHandler)
	mux.Handle("POST /-/reload", rl)
}

func healthHandler(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("OK\n"))
}

const (
	readHeaderTimeout = 5 * time.Second
	idleTimeout       = 2 * time.Minute
)

const shutdownTimeout = 10 * time.Second

// probeTimeoutOffset is subtracted from the Prometheus scrape timeout, as in
// blackbox_exporter, so a probe times out and reports it before the scrape does.
const probeTimeoutOffset = 500 * time.Millisecond

// serve runs listenAndServe, reloading config on SIGHUP and shutting srv down
// gracefully on any other signal from sigCh. It returns once in-flight
// requests have drained.
func serve(logger *slog.Logger, srv *http.Server, listenAndServe func() error, sigCh chan os.Signal, rl *reloader) error {
	stop := make(chan struct{})
	shutdownDone := make(chan struct{})

	go func() {
		defer close(shutdownDone)
		for {
			select {
			case <-stop:
				return
			case sig := <-sigCh:
				if sig == syscall.SIGHUP {
					logger.Info("received SIGHUP, reloading config")
					_ = rl.reload()
					continue
				}
				// Restore default handling so a second signal terminates the
				// process instead of waiting out the drain.
				signal.Stop(sigCh)
				logger.Info("received signal, shutting down HTTP server", "signal", sig)
				shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
				if err := srv.Shutdown(shutdownCtx); err != nil {
					logger.Error("HTTP server shutdown error", "error", err)
				}
				cancel()
				return
			}
		}
	}()

	err := listenAndServe()
	close(stop)

	// listenAndServe returns as soon as the listener closes; wait for the drain.
	<-shutdownDone

	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	logger.Info("shutdown complete")
	return nil
}

func main() {
	cfg := parseFlags(os.Args[1:])

	logLevel := &slog.LevelVar{}
	logLevel.Set(cfg.LogLevel)
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: logLevel}))

	reloadMetrics := newConfigReloadMetrics()
	prometheus.MustRegister(reloadMetrics.successful, reloadMetrics.timestamp)

	modules, err := config.Load(cfg.ConfigFile, logger)
	reloadMetrics.record(err)
	if err != nil {
		logger.Error("failed to load config", "path", cfg.ConfigFile, "error", err)
		os.Exit(1)
	}
	if cfg.CheckConfig {
		if err := checkConfig(logger, cfg, len(modules)); err != nil {
			logger.Error("invalid web config", "path", *cfg.Web.WebConfigFile, "error", err)
			os.Exit(1)
		}
		return
	}

	var live atomic.Pointer[map[string]config.Module]
	live.Store(&modules)
	prometheus.MustRegister(knownHostsLinesCollector{live: &live})
	rl := &reloader{
		logger:     logger,
		configFile: cfg.ConfigFile,
		live:       &live,
		metrics:    reloadMetrics,
	}

	logger.Info("Starting SSH Transport Exporter",
		"version", buildinfo.Version,
		"listen_addresses", *cfg.Web.WebListenAddresses,
		"config_file", cfg.ConfigFile,
		"module_count", len(modules),
	)

	if ok, soft, needed := fdlimit.Sufficient(cfg.MaxConcurrentProbe); !ok {
		logger.Warn("file descriptor limit is too low for the configured probe concurrency; probes may fail with 'too many open files'",
			"soft_limit", soft, "needed", needed, "probe_max_concurrent", cfg.MaxConcurrentProbe)
	}

	probeRequests := prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: "ssh_transport_exporter",
			Name:      "probe_requests_total",
			Help:      "Total probe requests served by module and HTTP status code. Module is empty when the request named no configured module.",
		},
		[]string{"module", "code"},
	)
	prometheus.MustRegister(probeRequests)

	probesInFlight := prometheus.NewGauge(
		prometheus.GaugeOpts{
			Namespace: "ssh_transport_exporter",
			Name:      "probes_in_flight",
			Help:      "Probes currently running.",
		},
	)
	prometheus.MustRegister(probesInFlight)

	prometheus.MustRegister(version.NewCollector("ssh_transport_exporter"))

	mux := http.NewServeMux()
	// {$} matches only the root, so any other unrouted path still 404s.
	mux.HandleFunc("GET /{$}", landingPageHandler)
	addLifecycleHandlers(mux, rl)
	mux.HandleFunc("GET /config", configHandler(&live, logger))
	mux.Handle("/metrics", promhttp.Handler())
	mux.HandleFunc("GET /probe", probehttp.Handler(probehttp.Options{
		Logger:        logger,
		Timeout:       cfg.ProbeTimeout,
		TimeoutOffset: probeTimeoutOffset,
		MaxConcurrent: cfg.MaxConcurrentProbe,
		Requests:      probeRequests,
		InFlight:      probesInFlight,
		Live:          &live,
	}))

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       idleTimeout,
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)

	listenAndServe := func() error { return web.ListenAndServe(srv, cfg.Web, logger) }
	if err := serve(logger, srv, listenAndServe, sigCh, rl); err != nil {
		logger.Error("HTTP server error", "error", err)
		os.Exit(1)
	}
}

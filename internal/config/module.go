package config

import (
	"bytes"
	"fmt"
	"log/slog"

	"go.yaml.in/yaml/v3"

	"github.com/raphaelthomas/ssh_transport_exporter/internal/knownhosts"
	"github.com/raphaelthomas/ssh_transport_exporter/internal/probe"
)

// Module is a ready-to-probe configuration. Its known_hosts is parsed at load,
// so per-probe requests never touch the filesystem.
type Module struct {
	Options probe.Options
	// KnownHostsFiles are the files Options.KnownHosts was loaded from.
	KnownHostsFiles []knownhosts.File
	AllowedTargets  []TargetMatcher
	AllowedPorts    map[int]struct{}
	TargetPort      int

	// settings is the module as resolved from the config file, for Marshal.
	settings rawConfigModule
}

// Load reads and validates the config file and builds ready-to-probe modules,
// for both startup and SIGHUP reload.
func Load(configFilePath string, logger *slog.Logger) (map[string]Module, error) {
	raw, err := loadRawConfig(configFilePath)
	if err != nil {
		return nil, fmt.Errorf("loading config file: %w", err)
	}
	return build(raw, logger)
}

func build(raw *rawConfig, logger *slog.Logger) (map[string]Module, error) {
	modules := make(map[string]Module, len(raw.Modules))
	// Modules that share a known_hosts file share one read of it.
	dbs := make(map[string]*knownhosts.DB)
	for name, mod := range raw.Modules {
		knownHosts, ok := dbs[mod.KnownHostsFile]
		if !ok {
			var err error
			if knownHosts, err = knownhosts.Load(mod.KnownHostsFile); err != nil {
				return nil, fmt.Errorf("module %q: loading known_hosts: %w", name, err)
			}
			for _, f := range knownHosts.Files() {
				if len(f.Invalid) == 0 {
					continue
				}
				logger.Warn("skipping invalid known_hosts lines", "known_hosts_file", f.Name, "count", len(f.Invalid))
				for _, l := range f.Invalid {
					logger.Debug("skipping invalid known_hosts line", "known_hosts_file", f.Name, "line", l.Line, "error", l.Err)
				}
			}
			dbs[mod.KnownHostsFile] = knownHosts
		}

		allowedTargets, err := resolveAllowedTargets(mod.AllowedTargets)
		if err != nil {
			return nil, fmt.Errorf("module %q: %w", name, err)
		}

		allowedPorts := make(map[int]struct{}, len(mod.AllowedPorts))
		for _, p := range mod.AllowedPorts {
			allowedPorts[p] = struct{}{}
		}

		p := mod.resolved
		mod.behaviour = behaviourOf(p)
		modules[name] = Module{
			Options: probe.Options{
				KnownHosts:                        knownHosts,
				Profile:                           &p,
				StripServerIdentificationComments: *mod.StripServerIdentificationComments,
				Logger:                            logger,
			},
			KnownHostsFiles: knownHosts.Files(),
			AllowedTargets:  allowedTargets,
			AllowedPorts:    allowedPorts,
			TargetPort:      mod.TargetPort,
			settings:        mod,
		}
		logger.Debug("loaded module",
			"module", name,
			"known_hosts_file", mod.KnownHostsFile,
			"allowed_targets", mod.AllowedTargets,
			"allowed_ports", mod.AllowedPorts,
			"target_port", mod.TargetPort,
			"profile", p.Name,
			"ciphers", p.Ciphers,
			"kex_algorithms", p.KeyExchanges,
			"macs", p.MACs,
			"host_key_algorithms", p.HostKeyAlgorithms,
			"host_key_algorithms_order_by_known_hosts", p.OrderByKnownHosts,
			"ca_signature_algorithms", p.CASignatureAlgorithms,
			"host_certificate_allow_plain_key_fallback", p.PlainKeyFallback,
			"host_certificate_allow_wildcard_principals", p.WildcardPrincipals,
			"host_certificate_require_principals", p.RequirePrincipals,
			"cert_authority_lines_match_plain_keys", p.CALinesMatchPlainKeys,
			"strip_server_identification_comments", *mod.StripServerIdentificationComments,
		)
	}
	return modules, nil
}

// Marshal writes modules as a config file that sets every key of every module.
func Marshal(modules map[string]Module) ([]byte, error) {
	cfg := rawConfig{Modules: make(map[string]rawConfigModule, len(modules))}
	for name, m := range modules {
		cfg.Modules[name] = m.settings
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(cfg); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

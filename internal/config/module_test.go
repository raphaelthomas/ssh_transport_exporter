package config

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/raphaelthomas/ssh_transport_exporter/internal/probe"
)

func newHostKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating ed25519 key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("NewSignerFromKey: %v", err)
	}
	return signer.PublicKey()
}

func writeKnownHosts(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(path, []byte(content+"\n"), 0o600); err != nil {
		t.Fatalf("writing known_hosts: %v", err)
	}
	return path
}

func exercise(kh probe.KnownHosts, key ssh.PublicKey) error {
	return kh.Host("example.com:22").Check(key, time.Now())
}

func TestLoadStripServerIdentificationComments(t *testing.T) {
	content := fmt.Sprintf(`
known_hosts_file: %q
allowed_targets: ["example.com"]
modules:
  keeps: {}
  strips:
    strip_server_identification_comments: true
`, writeKnownHosts(t, knownhosts.Line([]string{"example.com:22"}, newHostKey(t))))

	modules, err := Load(writeConfig(t, content), discardLogger())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := modules["keeps"].Options.StripServerIdentificationComments; got {
		t.Error("keeps: StripServerIdentificationComments = true, want false by default")
	}
	if got := modules["strips"].Options.StripServerIdentificationComments; !got {
		t.Error("strips: StripServerIdentificationComments = false, want true")
	}
}

// The top-level default enables stripping for modules that don't set it, and a
// module's own value overrides it.
func TestLoadStripServerIdentificationCommentsDefault(t *testing.T) {
	content := fmt.Sprintf(`
known_hosts_file: %q
allowed_targets: ["example.com"]
strip_server_identification_comments: true
modules:
  inherits: {}
  opts_out:
    strip_server_identification_comments: false
`, writeKnownHosts(t, knownhosts.Line([]string{"example.com:22"}, newHostKey(t))))

	modules, err := Load(writeConfig(t, content), discardLogger())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	for name, want := range map[string]bool{"inherits": true, "opts_out": false} {
		if got := modules[name].Options.StripServerIdentificationComments; got != want {
			t.Errorf("%s: StripServerIdentificationComments = %t, want %t", name, got, want)
		}
	}
}

func TestLoadKnownHostsFile(t *testing.T) {
	pub := newHostKey(t)
	line := knownhosts.Line([]string{"example.com:22"}, pub)

	content := fmt.Sprintf(`
known_hosts_file: %q
allowed_targets: ["example.com"]
target_port: 22
allowed_ports: [22, 2222]
modules:
  default: {}
`, writeKnownHosts(t, line))

	modules, err := Load(writeConfig(t, content), discardLogger())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	mod, ok := modules[DefaultModuleName]
	if !ok {
		t.Fatalf("default module missing; got %v", modules)
	}
	if mod.Options.KnownHosts == nil {
		t.Fatal("KnownHosts is nil")
	}
	if mod.TargetPort != 22 {
		t.Errorf("TargetPort = %d, want 22", mod.TargetPort)
	}
	if _, ok := mod.AllowedPorts[22]; !ok {
		t.Errorf("AllowedPorts missing 22: %v", mod.AllowedPorts)
	}
	if _, ok := mod.AllowedPorts[2222]; !ok {
		t.Errorf("AllowedPorts missing 2222: %v", mod.AllowedPorts)
	}
	if len(mod.AllowedTargets) == 0 {
		t.Fatal("AllowedTargets is empty")
	}
	if !mod.AllowedTargets[0].Match("example.com") {
		t.Error("AllowedTargets[0] does not match example.com")
	}

	if err := exercise(mod.Options.KnownHosts, pub); err != nil {
		t.Errorf("KnownHosts rejected the correct host key: %v", err)
	}
	if err := exercise(mod.Options.KnownHosts, newHostKey(t)); err == nil {
		t.Error("KnownHosts accepted a wrong host key, want error")
	}
}

// Modules that share a known_hosts file share one read of it, so they report
// the same lines, and the file's invalid lines are logged in one warning.
func TestLoadKnownHostsInvalidLines(t *testing.T) {
	path := writeKnownHosts(t, knownhosts.Line([]string{"example.com:22"}, newHostKey(t))+"\ngarbage\ngarbage")
	content := fmt.Sprintf(`
known_hosts_file: %q
allowed_targets: ["example.com"]
modules:
  a: {}
  b: {}
`, path)

	var logs bytes.Buffer
	modules, err := Load(writeConfig(t, content), slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn})))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	for _, name := range []string{"a", "b"} {
		files := modules[name].KnownHostsFiles
		if len(files) != 1 || files[0].Name != path || files[0].Valid != 1 || len(files[0].Invalid) != 2 {
			t.Errorf("%s: KnownHostsFiles = %+v, want %s with 1 valid and 2 invalid lines", name, files, path)
		}
	}
	if modules["a"].Options.KnownHosts != modules["b"].Options.KnownHosts {
		t.Error("modules a and b read the shared known_hosts file separately, want one read")
	}
	want := fmt.Sprintf(`"msg":"skipping invalid known_hosts lines","known_hosts_file":%q,"count":2}`, path)
	if n := strings.Count(logs.String(), `"level":"WARN"`); n != 1 || !strings.Contains(logs.String(), want) {
		t.Errorf("logged %d warnings, want 1 with %s; logs:\n%s", n, want, logs.String())
	}
}

func TestLoadCiphersAndAlgorithmsPassThrough(t *testing.T) {
	pub := newHostKey(t)
	line := knownhosts.Line([]string{"example.com:22"}, pub)

	content := fmt.Sprintf(`
known_hosts_file: %q
allowed_targets: ["example.com"]
modules:
  default:
    ciphers: ["aes128-gcm@openssh.com"]
    host_key_algorithms: ["ssh-ed25519"]
    ca_signature_algorithms: ["ssh-ed25519", "rsa-sha2-512"]
`, writeKnownHosts(t, line))

	modules, err := Load(writeConfig(t, content), discardLogger())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	mod := modules[DefaultModuleName]
	if got := mod.Options.Profile.Ciphers; len(got) != 1 || got[0] != "aes128-gcm@openssh.com" {
		t.Errorf("Ciphers = %v, want [aes128-gcm@openssh.com]", got)
	}
	if got := mod.Options.Profile.HostKeyAlgorithms; len(got) != 1 || got[0] != "ssh-ed25519" {
		t.Errorf("HostKeyAlgorithms = %v, want [ssh-ed25519]", got)
	}
	if got := mod.Options.Profile.CASignatureAlgorithms; len(got) != 2 || got[0] != "ssh-ed25519" || got[1] != "rsa-sha2-512" {
		t.Errorf("CASignatureAlgorithms = %v, want [ssh-ed25519 rsa-sha2-512]", got)
	}
}

func TestLoadHostKeyAlgorithmsOrderByKnownHosts(t *testing.T) {
	content := fmt.Sprintf(`
known_hosts_file: %q
allowed_targets: ["example.com"]
modules:
  left_out: {}
  ordered:
    host_key_algorithms_order_by_known_hosts: true
  fixed:
    host_key_algorithms_order_by_known_hosts: false
`, writeKnownHosts(t, knownhosts.Line([]string{"example.com:22"}, newHostKey(t))))

	modules, err := Load(writeConfig(t, content), discardLogger())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	for name, want := range map[string]bool{"left_out": true, "ordered": true, "fixed": false} {
		if got := modules[name].Options.Profile.OrderByKnownHosts; got != want {
			t.Errorf("%s: OrderByKnownHosts = %t, want %t", name, got, want)
		}
	}
}

func TestLoadHostCertificateAllowPlainKeyFallback(t *testing.T) {
	content := fmt.Sprintf(`
known_hosts_file: %q
allowed_targets: ["example.com"]
modules:
  left_out: {}
  fallback:
    host_certificate_allow_plain_key_fallback: true
  no_fallback:
    host_certificate_allow_plain_key_fallback: false
`, writeKnownHosts(t, knownhosts.Line([]string{"example.com:22"}, newHostKey(t))))

	modules, err := Load(writeConfig(t, content), discardLogger())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	for name, want := range map[string]bool{"left_out": true, "fallback": true, "no_fallback": false} {
		if got := modules[name].Options.Profile.PlainKeyFallback; got != want {
			t.Errorf("%s: PlainKeyFallback = %t, want %t", name, got, want)
		}
	}
}

func TestLoadHostCertificateAllowWildcardPrincipals(t *testing.T) {
	content := fmt.Sprintf(`
known_hosts_file: %q
allowed_targets: ["example.com"]
modules:
  left_out: {}
  patterns:
    host_certificate_allow_wildcard_principals: true
  exact:
    host_certificate_allow_wildcard_principals: false
`, writeKnownHosts(t, knownhosts.Line([]string{"example.com:22"}, newHostKey(t))))

	modules, err := Load(writeConfig(t, content), discardLogger())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	for name, want := range map[string]bool{"left_out": true, "patterns": true, "exact": false} {
		if got := modules[name].Options.Profile.WildcardPrincipals; got != want {
			t.Errorf("%s: WildcardPrincipals = %t, want %t", name, got, want)
		}
	}
}

func TestLoadHostCertificateRequirePrincipals(t *testing.T) {
	content := fmt.Sprintf(`
known_hosts_file: %q
allowed_targets: ["example.com"]
modules:
  left_out: {}
  required:
    host_certificate_require_principals: true
  optional:
    host_certificate_require_principals: false
`, writeKnownHosts(t, knownhosts.Line([]string{"example.com:22"}, newHostKey(t))))

	modules, err := Load(writeConfig(t, content), discardLogger())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	for name, want := range map[string]bool{"left_out": true, "required": true, "optional": false} {
		if got := modules[name].Options.Profile.RequirePrincipals; got != want {
			t.Errorf("%s: RequirePrincipals = %t, want %t", name, got, want)
		}
	}
}

func TestLoadCertAuthorityLinesMatchPlainKeys(t *testing.T) {
	content := fmt.Sprintf(`
known_hosts_file: %q
allowed_targets: ["example.com"]
modules:
  left_out: {}
  plain_lines:
    cert_authority_lines_match_plain_keys: false
  all_lines:
    cert_authority_lines_match_plain_keys: true
`, writeKnownHosts(t, knownhosts.Line([]string{"example.com:22"}, newHostKey(t))))

	modules, err := Load(writeConfig(t, content), discardLogger())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	for name, want := range map[string]bool{"left_out": false, "plain_lines": false, "all_lines": true} {
		if got := modules[name].Options.Profile.CALinesMatchPlainKeys; got != want {
			t.Errorf("%s: CALinesMatchPlainKeys = %t, want %t", name, got, want)
		}
	}
}

// A top-level list of "**", 0.0.0.0/0 and ::/0 opens every module without a
// list of its own to any target.
func TestLoadAnyTarget(t *testing.T) {
	content := fmt.Sprintf(`
known_hosts_file: %q
allowed_targets: ["**", "0.0.0.0/0", "::/0"]
modules:
  open: {}
  restricted:
    allowed_targets: ["example.com"]
`, writeKnownHosts(t, knownhosts.Line([]string{"example.com:22"}, newHostKey(t))))

	modules, err := Load(writeConfig(t, content), discardLogger())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	allowed := func(module, host string) bool {
		return slices.ContainsFunc(modules[module].AllowedTargets, func(m TargetMatcher) bool { return m.Match(host) })
	}
	for _, host := range []string{"localhost", "a.b.example.org", "192.0.2.1", "2001:db8::1"} {
		if !allowed("open", host) {
			t.Errorf("open: %s not allowed, want allowed", host)
		}
		if allowed("restricted", host) {
			t.Errorf("restricted: %s allowed, want refused", host)
		}
	}
}

// Marshal writes every key of every module, and loading its output gives the
// same modules.
func TestMarshalRoundTrip(t *testing.T) {
	content := fmt.Sprintf(`
known_hosts_file: %q
allowed_targets: ["*.example.com"]
allowed_ports: [22, 2222]
profile: openssh-10.4
modules:
  default: {}
  legacy:
    profile: openssh-9.2
    ciphers: [aes128-ctr]
    host_certificate_require_principals: true
    target_port: 2222
    strip_server_identification_comments: true
`, writeKnownHosts(t, knownhosts.Line([]string{"example.com:22"}, newHostKey(t))))

	modules, err := Load(writeConfig(t, content), discardLogger())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	first, err := Marshal(modules)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	again, err := Load(writeConfig(t, string(first)), discardLogger())
	if err != nil {
		t.Fatalf("Load of Marshal output: %v\n%s", err, first)
	}
	second, err := Marshal(again)
	if err != nil {
		t.Fatalf("Marshal of reloaded modules: %v", err)
	}
	if !bytes.Equal(first, second) {
		t.Errorf("round trip changed the config:\nfirst:\n%s\nsecond:\n%s", first, second)
	}

	var out struct {
		Modules map[string]map[string]any `yaml:"modules"`
	}
	if err := yaml.Unmarshal(first, &out); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	keys := []string{
		"known_hosts_file", "allowed_targets", "allowed_ports", "target_port",
		"profile", "ciphers", "kex_algorithms", "macs", "host_key_algorithms",
		"host_key_algorithms_order_by_known_hosts", "ca_signature_algorithms",
		"host_certificate_allow_plain_key_fallback", "host_certificate_allow_wildcard_principals",
		"host_certificate_require_principals", "cert_authority_lines_match_plain_keys",
		"strip_server_identification_comments",
	}
	for name, wantProfile := range map[string]string{"default": "openssh-10.3", "legacy": "openssh-8.8"} {
		mod := out.Modules[name]
		for _, k := range keys {
			if _, ok := mod[k]; !ok {
				t.Errorf("%s: %s missing", name, k)
			}
		}
		if len(mod) != len(keys) {
			t.Errorf("%s: %d keys, want %d", name, len(mod), len(keys))
		}
		if mod["profile"] != wantProfile {
			t.Errorf("%s: profile = %v, want %s", name, mod["profile"], wantProfile)
		}
	}
}

func TestLoadErrors(t *testing.T) {
	t.Run("bad known_hosts", func(t *testing.T) {
		content := fmt.Sprintf(`
known_hosts_file: %q
allowed_targets: ["example.com"]
modules:
  default: {}
`, writeKnownHosts(t, "this is not a valid known_hosts entry"))
		_, err := Load(writeConfig(t, content), discardLogger())
		if err == nil {
			t.Fatal("Load = nil error, want error for invalid known_hosts")
		}
	})

	t.Run("no allowed_targets", func(t *testing.T) {
		pub := newHostKey(t)
		line := knownhosts.Line([]string{"example.com:22"}, pub)
		content := fmt.Sprintf(`
known_hosts_file: %q
modules:
  default: {}
`, writeKnownHosts(t, line))
		_, err := Load(writeConfig(t, content), discardLogger())
		if err == nil {
			t.Fatal("Load = nil error, want error for missing allowed_targets")
		}
	})

	t.Run("propagates loadRawConfig error", func(t *testing.T) {
		_, err := Load(filepath.Join(t.TempDir(), "missing.yaml"), discardLogger())
		if err == nil {
			t.Fatal("Load = nil error, want error for missing config file")
		}
	})
}

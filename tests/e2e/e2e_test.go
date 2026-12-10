//go:build e2e

// Package e2e probes the real SSH servers that compose.yaml starts.
package e2e

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	xknownhosts "golang.org/x/crypto/ssh/knownhosts"

	"github.com/raphaelthomas/ssh_transport_exporter/internal/knownhosts"
	"github.com/raphaelthomas/ssh_transport_exporter/internal/probe"
	"github.com/raphaelthomas/ssh_transport_exporter/internal/profile"
)

const (
	readyTimeout = 60 * time.Second
	probeTimeout = 10 * time.Second
)

type server struct {
	name     string
	addr     string
	software string // softwareversion prefix
}

// servers must match the host ports in compose.yaml.
var servers = []server{
	{"openssh-rocky8", "127.0.0.1:2201", "OpenSSH_"},
	{"openssh-rocky9", "127.0.0.1:2202", "OpenSSH_"},
	{"openssh-ubuntu2204", "127.0.0.1:2203", "OpenSSH_"},
	{"openssh-debian12", "127.0.0.1:2204", "OpenSSH_"},
	{"openssh-ubuntu2404", "127.0.0.1:2205", "OpenSSH_"},
	{"openssh-rocky10", "127.0.0.1:2206", "OpenSSH_"},
	{"openssh-debian13", "127.0.0.1:2207", "OpenSSH_"},
	{"openssh-ubuntu2604", "127.0.0.1:2208", "OpenSSH_"},
	{"openssh-alpine", "127.0.0.1:2209", "OpenSSH_"},
	{"openssh-debian13-no-principals", "127.0.0.1:2210", "OpenSSH_"},
	{"dropbear", "127.0.0.1:2221", "dropbear"},
	{"tinyssh", "127.0.0.1:2222", "tinyssh"},
	{"asyncssh", "127.0.0.1:2223", "AsyncSSH_"},
	{"erlang", "127.0.0.1:2224", "Erlang/"},
}

var aeadCiphers = []string{ssh.CipherAES128GCM, ssh.CipherAES256GCM, ssh.CipherChaCha20Poly1305}

func lookup(t *testing.T, name string) server {
	t.Helper()
	i := slices.IndexFunc(servers, func(s server) bool { return s.name == name })
	if i < 0 {
		t.Fatalf("no server %q", name)
	}
	return servers[i]
}

// firstKey records the host key the server presented, a certificate if any,
// and rejects every key, so verification fails.
type firstKey struct{ key *ssh.PublicKey }

func (f firstKey) Host(string) knownhosts.Host { return f }

func (firstKey) Lines() []knownhosts.Line { return nil }

func (f firstKey) Check(key ssh.PublicKey, _ time.Time) error {
	if _, cert := key.(*ssh.Certificate); cert || *f.key == nil {
		*f.key = key
	}
	return errors.New("first use")
}

// trustOnFirstUse retries until a probe with opts gets through the key
// exchange, which fails as no host key verifies, and returns the host key the
// server presented. That also waits for the container to come up.
func trustOnFirstUse(t *testing.T, addr string, opts probe.Options) ssh.PublicKey {
	t.Helper()
	var hostKey ssh.PublicKey
	opts.KnownHosts = firstKey{&hostKey}
	deadline := time.Now().Add(readyTimeout)
	for {
		hostKey = nil
		ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
		result := probe.Run(ctx, addr, opts)
		cancel()
		if result.KEXAlgorithm != "" {
			t.Logf("first use: %q", result.ServerIdentification.String)
			return hostKey
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s not ready after %s: %s/%s", addr, readyTimeout, result.ErrorPhase, result.ErrorReason)
		}
		time.Sleep(time.Second)
	}
}

// loadKnownHosts writes content to a known_hosts file and loads it.
func loadKnownHosts(t *testing.T, content string) *knownhosts.DB {
	t.Helper()
	path := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(path, []byte(content+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := knownhosts.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return db
}

// testProfile returns the default profile, changed by change.
func testProfile(change func(*profile.Profile)) *profile.Profile {
	p := profile.Default()
	change(&p)
	return &p
}

func probeVerified(t *testing.T, addr string, opts probe.Options) probe.Result {
	t.Helper()
	key := trustOnFirstUse(t, addr, opts)
	// Without its CA listed, a certificate verifies through the host key inside it.
	if cert, ok := key.(*ssh.Certificate); ok {
		key = cert.Key
	}
	opts.KnownHosts = loadKnownHosts(t, xknownhosts.Line([]string{addr}, key))
	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	defer cancel()
	result := probe.Run(ctx, addr, opts)
	if !result.Success {
		t.Fatalf("probe failed: %s/%s", result.ErrorPhase, result.ErrorReason)
	}
	return result
}

func TestServers(t *testing.T) {
	for _, s := range servers {
		t.Run(s.name, func(t *testing.T) {
			t.Parallel()
			result := probeVerified(t, s.addr, probe.Options{})
			id := result.ServerIdentification
			t.Logf("%q, kex %s", id.String, result.KEXAlgorithm)

			if !strings.HasPrefix(id.SoftwareVersion, s.software) {
				t.Errorf("softwareversion = %q, want prefix %q", id.SoftwareVersion, s.software)
			}
			for name, alg := range map[string]string{
				"kex":                     result.KEXAlgorithm,
				"host key":                result.ServerHostKeyAlgorithm,
				"cipher client to server": result.EncryptionClientToServer,
				"cipher server to client": result.EncryptionServerToClient,
			} {
				if alg == "" {
					t.Errorf("%s algorithm not reported", name)
				}
			}
			if !slices.Contains(aeadCiphers, result.EncryptionClientToServer) && result.MACClientToServer == "" {
				t.Errorf("MAC client to server not reported for cipher %s", result.EncryptionClientToServer)
			}
			if !slices.Contains(aeadCiphers, result.EncryptionServerToClient) && result.MACServerToClient == "" {
				t.Errorf("MAC server to client not reported for cipher %s", result.EncryptionServerToClient)
			}
		})
	}
}

// TestHostCertificate verifies the host certificates that the OpenSSH servers
// sign at start with the CA from make e2e, through a @cert-authority line.
// openssh-alpine stays stock for TestNoCommonHostKeyAlgorithm;
// openssh-debian13-no-principals serves TestHostCertificateWithoutPrincipals.
func TestHostCertificate(t *testing.T) {
	ca, err := os.ReadFile(filepath.Join(os.Getenv("E2E_CA_DIR"), "ca.pub"))
	if err != nil {
		t.Fatalf("reading the CA from make e2e: %v", err)
	}
	var certServers []server
	var hosts []string
	for _, s := range servers {
		if strings.HasPrefix(s.name, "openssh-") && s.name != "openssh-alpine" && s.name != "openssh-debian13-no-principals" {
			certServers = append(certServers, s)
			_, port, _ := net.SplitHostPort(s.addr)
			hosts = append(hosts, "[127.0.0.1]:"+port)
		}
	}
	// One pattern per server, so the line also suits x/crypto's knownhosts, which
	// reads a pattern without a port as port 22.
	kh := loadKnownHosts(t, "@cert-authority "+strings.Join(hosts, ",")+" "+string(ca))

	for _, s := range certServers {
		t.Run(s.name, func(t *testing.T) {
			t.Parallel()
			trustOnFirstUse(t, s.addr, probe.Options{})

			ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
			defer cancel()
			result := probe.Run(ctx, s.addr, probe.Options{KnownHosts: kh})
			if !result.Success {
				t.Fatalf("probe failed: %s/%s", result.ErrorPhase, result.ErrorReason)
			}
			if !strings.HasSuffix(result.ServerHostKeyAlgorithm, "-cert-v01@openssh.com") {
				t.Errorf("host key algorithm = %q, want a certificate", result.ServerHostKeyAlgorithm)
			}
			if result.ServerHostKeyVerifiedBy != probe.VerifiedByCAKey {
				t.Errorf("verified by %q, want %q", result.ServerHostKeyVerifiedBy, probe.VerifiedByCAKey)
			}
			// ssh-keygen signs for forever by default.
			if !result.ServerHostCertificate || result.ServerHostCertificateValidAfter != 0 || result.ServerHostCertificateValidBefore != ssh.CertTimeInfinity {
				t.Errorf("ServerHostCertificate = %t, valid %d to %d, want true, 0 to forever",
					result.ServerHostCertificate, result.ServerHostCertificateValidAfter, result.ServerHostCertificateValidBefore)
			}
		})
	}
}

// TestHostCertificateWithoutPrincipals checks a host certificate that
// ssh-keygen signed without principals: it fails unless principals are
// optional, then verifies through its CA.
func TestHostCertificateWithoutPrincipals(t *testing.T) {
	s := lookup(t, "openssh-debian13-no-principals")
	ca, err := os.ReadFile(filepath.Join(os.Getenv("E2E_CA_DIR"), "ca.pub"))
	if err != nil {
		t.Fatalf("reading the CA from make e2e: %v", err)
	}
	_, port, _ := net.SplitHostPort(s.addr)
	kh := loadKnownHosts(t, "@cert-authority [127.0.0.1]:"+port+" "+string(ca))
	trustOnFirstUse(t, s.addr, probe.Options{})

	tests := []struct {
		name       string
		require    bool
		wantReason string
	}{
		{"required", true, probe.ErrReasonServerHostCertificatePrincipalNotListed},
		{"optional", false, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
			defer cancel()
			result := probe.Run(ctx, s.addr, probe.Options{KnownHosts: kh, Profile: testProfile(func(p *profile.Profile) { p.RequirePrincipals = tt.require })})
			if result.ErrorReason != tt.wantReason {
				t.Errorf("ErrorReason = %q, want %q", result.ErrorReason, tt.wantReason)
			}
			if !strings.HasSuffix(result.ServerHostKeyAlgorithm, "-cert-v01@openssh.com") {
				t.Errorf("host key algorithm = %q, want a certificate", result.ServerHostKeyAlgorithm)
			}
			if !tt.require && result.ServerHostKeyVerifiedBy != probe.VerifiedByCAKey {
				t.Errorf("verified by %q, want %q", result.ServerHostKeyVerifiedBy, probe.VerifiedByCAKey)
			}
		})
	}
}

// TestKnownHostsKeyType checks that the probe asks for the host key type
// known_hosts lists, here only the rsa key of a server that also has ed25519.
func TestKnownHostsKeyType(t *testing.T) {
	s := lookup(t, "openssh-alpine")
	rsaKey := trustOnFirstUse(t, s.addr, probe.Options{Profile: testProfile(func(p *profile.Profile) { p.HostKeyAlgorithms = []string{ssh.KeyAlgoRSASHA512} })})
	_, port, _ := net.SplitHostPort(s.addr)
	kh := loadKnownHosts(t, "[127.0.0.1]:"+port+" "+string(ssh.MarshalAuthorizedKey(rsaKey)))

	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	defer cancel()
	result := probe.Run(ctx, s.addr, probe.Options{KnownHosts: kh})
	if !result.Success {
		t.Fatalf("probe failed: %s/%s", result.ErrorPhase, result.ErrorReason)
	}
	if result.ServerHostKeyAlgorithm != ssh.KeyAlgoRSASHA512 {
		t.Errorf("host key algorithm = %q, want %q", result.ServerHostKeyAlgorithm, ssh.KeyAlgoRSASHA512)
	}
}

func TestRSAHostKey(t *testing.T) {
	rsaOnly := []string{ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512}
	for _, name := range []string{"openssh-rocky8", "openssh-alpine"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			result := probeVerified(t, lookup(t, name).addr, probe.Options{Profile: testProfile(func(p *profile.Profile) { p.HostKeyAlgorithms = rsaOnly })})
			if !slices.Contains(rsaOnly, result.ServerHostKeyAlgorithm) {
				t.Errorf("host key algorithm = %q, want one of %q", result.ServerHostKeyAlgorithm, rsaOnly)
			}
		})
	}
}

func TestNoCommonHostKeyAlgorithm(t *testing.T) {
	addr := lookup(t, "openssh-alpine").addr
	trustOnFirstUse(t, addr, probe.Options{})

	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	defer cancel()
	// A stock sshd has no HostCertificate, so it offers no certificate algorithms.
	result := probe.Run(ctx, addr, probe.Options{
		Profile: testProfile(func(p *profile.Profile) {
			p.HostKeyAlgorithms = []string{
				ssh.CertAlgoED25519v01,
				ssh.CertAlgoECDSA256v01,
				ssh.CertAlgoECDSA384v01,
				ssh.CertAlgoECDSA521v01,
				ssh.CertAlgoRSASHA512v01,
				ssh.CertAlgoRSASHA256v01,
			}
		}),
	})
	if result.ErrorPhase != probe.ErrPhaseKeyExchange || result.ErrorReason != probe.ErrReasonNoCommonHostKey {
		t.Errorf("error = %s/%s, want %s/%s", result.ErrorPhase, result.ErrorReason, probe.ErrPhaseKeyExchange, probe.ErrReasonNoCommonHostKey)
	}
}

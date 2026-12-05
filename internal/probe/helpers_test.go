package probe

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	xknownhosts "golang.org/x/crypto/ssh/knownhosts"

	"github.com/raphaelthomas/ssh_transport_exporter/internal/knownhosts"
	"github.com/raphaelthomas/ssh_transport_exporter/internal/profile"
)

// testProfile returns the default profile, changed by change unless nil.
func testProfile(change func(*profile.Profile)) *profile.Profile {
	p := profile.Default()
	if change != nil {
		change(&p)
	}
	return &p
}

// loadKnownHosts writes lines to a known_hosts file and loads it.
func loadKnownHosts(t *testing.T, lines []string) *knownhosts.DB {
	t.Helper()
	path := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := knownhosts.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return db
}

// acceptKey lists key for addr, host:port, as the only known_hosts line.
func acceptKey(t *testing.T, addr string, key ssh.PublicKey) *knownhosts.DB {
	t.Helper()
	return loadKnownHosts(t, []string{knownHostsLine(xknownhosts.Normalize(addr), key)})
}

// knownHostsLine returns a known_hosts line for key; prefix holds the marker, if
// any, and the host patterns.
func knownHostsLine(prefix string, key ssh.PublicKey) string {
	return prefix + " " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
}

func newEd25519Signer(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

// newRSASigner returns an RSA signer restricted to algorithm.
func newRSASigner(t *testing.T, algorithm string) ssh.Signer {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	restricted, err := ssh.NewSignerWithAlgorithms(signer.(ssh.AlgorithmSigner), []string{algorithm})
	if err != nil {
		t.Fatal(err)
	}
	return restricted
}

func mustECDSA(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

// signWithoutPrincipals signs cert, which has no principals, with authority.
// SignCert refuses such a certificate, so it signs the certificate's bytes
// directly.
func signWithoutPrincipals(t *testing.T, cert *ssh.Certificate, authority ssh.Signer) {
	t.Helper()
	cert.Nonce, cert.SignatureKey, cert.Signature = []byte("nonce"), authority.PublicKey(), nil
	signed := cert.Marshal()
	sig, err := authority.Sign(rand.Reader, signed[:len(signed)-4])
	if err != nil {
		t.Fatal(err)
	}
	cert.Signature = sig
}

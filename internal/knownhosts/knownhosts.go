// Package knownhosts looks up known_hosts lines and checks host keys against
// them like OpenSSH. It returns x/crypto's knownhosts errors and, like x/crypto,
// accepts a CA key as a plain host key if its @cert-authority line matches.
package knownhosts

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // G505: known_hosts hashes host names with HMAC-SHA1.
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/raphaelthomas/ssh_transport_exporter/internal/match"
)

const (
	markerCert    = "cert-authority"
	markerRevoked = "revoked"
)

// line is a valid known_hosts line. A hashed line has salt and hash instead of
// patterns.
type line struct {
	marker     string
	patterns   []string
	salt, hash []byte
	known      knownhosts.KnownKey
}

// DB is a parsed set of known_hosts files.
type DB struct {
	lines []line
	files []File

	// mu guards hosts, the lines that match each lookup name looked up so far.
	// A reload builds a new DB, so hosts never goes stale.
	mu    sync.RWMutex
	hosts map[string][]*line
}

// maxCachedHosts bounds a DB's hosts, so made-up targets can't grow it without
// limit. Past it, a new name evicts an arbitrary one.
var maxCachedHosts = 1_000_000

// File is a known_hosts file as Load read it: how many lines were valid, and
// which it skipped. Blank and comment lines are neither.
type File struct {
	Name    string
	Valid   int
	Invalid []InvalidLine
}

// InvalidLine is a known_hosts line Load skipped, and why.
type InvalidLine struct {
	Line int
	Err  error
}

// Line is a known_hosts line. CertAuthority marks a @cert-authority line,
// Revoked one whose key a @revoked line for the same host revokes.
type Line struct {
	knownhosts.KnownKey
	CertAuthority bool
	Revoked       bool
}

// Load reads known_hosts files.
func Load(files ...string) (*DB, error) {
	db := &DB{}
	for _, file := range files {
		lines, f, err := read(file)
		if err != nil {
			return nil, err
		}
		db.lines = append(db.lines, lines...)
		db.files = append(db.files, f)
	}
	return db, nil
}

// Files returns the files Load read, in order.
func (db *DB) Files() []File {
	return db.files
}

// Host is what a DB lists for one target.
type Host interface {
	// Lines returns the lines that match the target, @revoked ones aside, in
	// file order.
	Lines() []Line
	// Check verifies key for the target at now like x/crypto's knownhosts
	// callback, but only lines that match the target apply, @revoked ones
	// included.
	Check(key ssh.PublicKey, now time.Time) error
}

// host is the Host for addr, host:port: the lines of a DB that match it.
type host struct {
	addr  string
	lines []*line
}

// Host returns what db lists for addr, host:port. A target whose lines are
// cached is looked up without going over db's lines.
func (db *DB) Host(addr string) Host {
	return &host{addr: addr, lines: db.matching(lookupName(addr))}
}

func (h *host) Lines() []Line {
	revoked := make(map[string]bool)
	for _, l := range h.lines {
		if l.marker == markerRevoked {
			revoked[plainKeyBlob(l.known.Key)] = true
		}
	}
	var lines []Line
	for _, l := range h.lines {
		if l.marker != markerRevoked {
			lines = append(lines, Line{KnownKey: l.known, CertAuthority: l.marker == markerCert, Revoked: revoked[plainKeyBlob(l.known.Key)]})
		}
	}
	return lines
}

// lookupName is OpenSSH's name for addr, host:port: host on port 22, else
// [host]:port.
func lookupName(addr string) string {
	return strings.ToLower(knownhosts.Normalize(addr))
}

// read parses file, skipping invalid lines like OpenSSH. Like x/crypto, it
// fails if file has invalid lines and no valid one.
func read(file string) ([]line, File, error) {
	//nolint:gosec // G304: reading the operator-supplied known_hosts path is the point.
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, File{}, err
	}
	var lines []line
	f := File{Name: file}
	for i, raw := range bytes.Split(data, []byte("\n")) {
		raw = bytes.TrimSpace(raw)
		if len(raw) == 0 || raw[0] == '#' {
			continue
		}
		l, err := parseLine(raw)
		if err != nil {
			f.Invalid = append(f.Invalid, InvalidLine{Line: i + 1, Err: err})
			continue
		}
		l.known.Filename, l.known.Line = file, i+1
		lines = append(lines, l)
	}
	if len(lines) == 0 && len(f.Invalid) > 0 {
		first := f.Invalid[0]
		return nil, File{}, fmt.Errorf("knownhosts: %s: no valid entries, line %d: %w", file, first.Line, first.Err)
	}
	f.Valid = len(lines)
	return lines, f, nil
}

func parseLine(raw []byte) (line, error) {
	marker, hosts, key, _, _, err := ssh.ParseKnownHosts(raw)
	switch {
	case errors.Is(err, io.EOF):
		return line{}, errors.New("truncated line")
	case err != nil:
		return line{}, err
	case marker != "" && marker != markerCert && marker != markerRevoked:
		return line{}, fmt.Errorf("invalid marker %q", "@"+marker)
	}
	l := line{marker: marker, known: knownhosts.KnownKey{Key: key}}
	// Like OpenSSH, a host field starting with '|' is a single hashed name.
	field := strings.Join(hosts, ",")
	if field[0] == '|' {
		l.salt, l.hash, err = decodeHash(field)
		return l, err
	}
	l.patterns = strings.Split(strings.ToLower(field), ",")
	return l, nil
}

// decodeHash decodes a hashed host name, |1|salt|hash.
func decodeHash(field string) (salt, hash []byte, err error) {
	parts := strings.Split(field, "|")
	if len(parts) != 4 || parts[1] != "1" {
		return nil, nil, fmt.Errorf("invalid hashed host %q", field)
	}
	if salt, err = base64.StdEncoding.DecodeString(parts[2]); err != nil {
		return nil, nil, err
	}
	if hash, err = base64.StdEncoding.DecodeString(parts[3]); err != nil {
		return nil, nil, err
	}
	return salt, hash, nil
}

// matches reports whether l applies to name, OpenSSH's lookup name: host on
// port 22, else [host]:port.
func (l *line) matches(name string) bool {
	if l.patterns == nil {
		mac := hmac.New(sha1.New, l.salt)
		mac.Write([]byte(name))
		return hmac.Equal(mac.Sum(nil), l.hash)
	}
	matched := false
	for _, p := range l.patterns {
		negated := strings.HasPrefix(p, "!")
		if !match.Pattern(name, strings.TrimPrefix(p, "!")) {
			continue
		}
		if negated {
			return false
		}
		matched = true
	}
	return matched
}

// CertChecker's IsRevoked gets no host name, so Check builds a CertChecker per
// call, on the lines that match the target.
func (h *host) Check(key ssh.PublicKey, now time.Time) error {
	checker := ssh.CertChecker{
		Clock: func() time.Time { return now },
		IsHostAuthority: func(auth ssh.PublicKey, _ string) bool {
			return slices.ContainsFunc(h.lines, func(l *line) bool { return l.marker == markerCert && keyEq(l.known.Key, auth) })
		},
		IsRevoked: func(cert *ssh.Certificate) bool {
			return revoked(h.lines, cert) != nil || revoked(h.lines, cert.SignatureKey) != nil
		},
		HostKeyFallback: func(_ string, _ net.Addr, plain ssh.PublicKey) error {
			return checkPlain(h.lines, plain)
		},
	}
	return checker.CheckHostKey(h.addr, nil, key)
}

// checkPlain checks a plain host key like x/crypto: every one of lines except
// @revoked ones, @cert-authority included, lists an accepted key.
func checkPlain(lines []*line, key ssh.PublicKey) error {
	if l := revoked(lines, key); l != nil {
		return &knownhosts.RevokedError{Revoked: l.known}
	}
	keyErr := &knownhosts.KeyError{}
	for _, l := range lines {
		if l.marker == markerRevoked {
			continue
		}
		keyErr.Want = append(keyErr.Want, l.known)
		if keyEq(l.known.Key, key) {
			return nil
		}
	}
	return keyErr
}

// revoked returns the @revoked one of lines that revokes key, or nil. Like
// x/crypto, a certificate stands for the key it certifies.
func revoked(lines []*line, key ssh.PublicKey) *line {
	blob := plainKeyBlob(key)
	for _, l := range lines {
		if l.marker == markerRevoked && plainKeyBlob(l.known.Key) == blob {
			return l
		}
	}
	return nil
}

// matching returns the lines that apply to name, from hosts if it has them; a
// nil DB has none.
func (db *DB) matching(name string) []*line {
	if db == nil {
		return nil
	}
	db.mu.RLock()
	lines, ok := db.hosts[name]
	db.mu.RUnlock()
	if ok {
		return lines
	}
	for i := range db.lines {
		if db.lines[i].matches(name) {
			lines = append(lines, &db.lines[i])
		}
	}
	db.mu.Lock()
	if db.hosts == nil {
		db.hosts = make(map[string][]*line)
	}
	if _, ok := db.hosts[name]; !ok && len(db.hosts) >= maxCachedHosts {
		// The runtime starts each map range at a random entry: evict that one.
		for evict := range db.hosts {
			delete(db.hosts, evict)
			break
		}
	}
	db.hosts[name] = lines
	db.mu.Unlock()
	return lines
}

func keyEq(a, b ssh.PublicKey) bool {
	return bytes.Equal(a.Marshal(), b.Marshal())
}

func plainKeyBlob(key ssh.PublicKey) string {
	if cert, ok := key.(*ssh.Certificate); ok {
		key = cert.Key
	}
	return string(key.Marshal())
}

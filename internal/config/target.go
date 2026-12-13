package config

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/raphaelthomas/ssh_transport_exporter/internal/normalize"
)

// TargetMatcher reports whether a target host, normalized via normalize.Hostname, is permitted.
type TargetMatcher interface {
	Match(host string) bool
}

func resolveAllowedTargets(patterns []string) ([]TargetMatcher, error) {
	if len(patterns) == 0 {
		return nil, errors.New("no allowed_targets configured")
	}

	matchers := make([]TargetMatcher, 0, len(patterns))
	for _, pat := range patterns {
		m, err := buildTarget(pat)
		if err != nil {
			return nil, err
		}
		matchers = append(matchers, m)
	}
	return matchers, nil
}

func buildTarget(pattern string) (TargetMatcher, error) {
	switch {
	case pattern == "":
		return nil, fmt.Errorf("empty target pattern")
	case strings.ContainsRune(pattern, '%'):
		return nil, fmt.Errorf("%q: IP address with zone is not allowed", pattern)
	case strings.HasPrefix(pattern, "*"):
		return newWildcardMatcher(pattern)
	case strings.ContainsRune(pattern, '*'):
		return nil, fmt.Errorf("%q: a wildcard must be the whole leftmost label", pattern)
	case strings.ContainsRune(pattern, '/'):
		return newCIDRMatcher(pattern)
	default:
		if addr, err := netip.ParseAddr(pattern); err == nil {
			return newIPMatcher(addr)
		}
		return newHostMatcher(pattern)
	}
}

type hostMatcher struct{ host string }

func newHostMatcher(pattern string) (TargetMatcher, error) {
	h := normalize.Hostname(pattern)
	if !isValidHostname(h) {
		return nil, fmt.Errorf("%q: invalid hostname", pattern)
	}
	return hostMatcher{host: h}, nil
}

func (m hostMatcher) Match(host string) bool { return host == m.host }

// isValidHostname reports whether s, lowercased, is a host name: labels of 1
// to 63 letters, digits, - or _, not starting or ending with -, at most 253
// characters in all, and a last label that isn't all digits, so IP literals
// never qualify.
func isValidHostname(s string) bool {
	labels := strings.Split(s, ".")
	if len(s) > 253 || strings.Trim(labels[len(labels)-1], "0123456789") == "" {
		return false
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, c := range l {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
				return false
			}
		}
	}
	return true
}

// wildcardMatcher matches host names below parent, the root if empty: exactly
// one label for *, as TLS wildcards do, one or more for **. Parent itself does
// not match.
type wildcardMatcher struct {
	parent string
	multi  bool
}

func newWildcardMatcher(pattern string) (TargetMatcher, error) {
	label, rest, dotted := strings.Cut(pattern, ".")
	if label != "*" && label != "**" {
		return nil, fmt.Errorf("%q: a wildcard must be the whole leftmost label", pattern)
	}
	parent := normalize.Hostname(rest)
	if dotted && !isValidHostname(parent) {
		return nil, fmt.Errorf("%q: invalid wildcard pattern", pattern)
	}
	return wildcardMatcher{parent: parent, multi: label == "**"}, nil
}

func (m wildcardMatcher) Match(host string) bool {
	if !isValidHostname(host) {
		return false
	}
	labels, ok := host, true
	if m.parent != "" {
		labels, ok = strings.CutSuffix(host, "."+m.parent)
	}
	return ok && (m.multi || !strings.Contains(labels, "."))
}

type ipMatcher struct{ addr netip.Addr }

func newIPMatcher(addr netip.Addr) (TargetMatcher, error) {
	if addr.Zone() != "" {
		return nil, fmt.Errorf("%q: IP address with zone is not allowed", addr)
	}
	return ipMatcher{addr: addr}, nil
}

func (m ipMatcher) Match(host string) bool {
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.Zone() != "" {
		return false
	}
	return addr == m.addr
}

type cidrMatcher struct{ prefix netip.Prefix }

func newCIDRMatcher(pattern string) (TargetMatcher, error) {
	prefix, err := netip.ParsePrefix(pattern)
	if err != nil {
		return nil, fmt.Errorf("%q: invalid CIDR: %w", pattern, err)
	}
	return cidrMatcher{prefix: prefix.Masked()}, nil
}

func (m cidrMatcher) Match(host string) bool {
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.Zone() != "" {
		return false
	}
	return m.prefix.Contains(addr)
}

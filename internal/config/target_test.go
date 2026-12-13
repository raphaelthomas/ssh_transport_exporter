package config

import (
	"strings"
	"testing"
)

func TestHostMatcher(t *testing.T) {
	m, err := newHostMatcher("Example.COM")
	if err != nil {
		t.Fatalf("newHostMatcher: %v", err)
	}
	tests := []struct {
		host string
		want bool
	}{
		{"example.com", true},
		{"other.com", false},
		{"sub.example.com", false},
		{"", false},
	}
	for _, tt := range tests {
		if got := m.Match(tt.host); got != tt.want {
			t.Errorf("hostMatcher.Match(%q) = %v, want %v", tt.host, got, tt.want)
		}
	}
	if _, err := newHostMatcher("."); err == nil {
		t.Error("newHostMatcher(\".\") = nil error, want error for empty hostname")
	}
}

func TestIsValidHostname(t *testing.T) {
	tests := map[string]bool{
		"localhost":                      true,
		"host.example.com":               true,
		"_acme-challenge.example.com":    true,
		"xn--bcher-kva.example":          true,
		"123.example.com":                true,
		strings.Repeat("a", 63):          true,
		strings.Repeat("a", 64):          false,
		strings.Repeat("a.", 126) + "aa": false, // 254 characters
		"":                               false,
		"a..example.com":                 false,
		".example.com":                   false,
		"-a.example.com":                 false,
		"a-.example.com":                 false,
		"a%b.example.com":                false,
		"a b":                            false,
		"Example.com":                    false, // not lowercased
		"192.0.2.1":                      false,
		"2001:db8::1":                    false,
		"fe80::1%eth0":                   false,
		"192.0.2.1%eth0":                 false,
	}
	for s, want := range tests {
		if got := isValidHostname(s); got != want {
			t.Errorf("isValidHostname(%q) = %v, want %v", s, got, want)
		}
	}
}

func TestWildcardMatcher(t *testing.T) {
	tests := map[string]map[string]bool{
		"*.example.com": {
			"a.example.com":          true,
			"host.example.com":       true,
			"example.com":            false, // parent does not match
			"a.b.example.com":        false, // multi-label does not match
			".example.com":           false, // empty label
			"aexample.com":           false, // not a subdomain
			"a.example.com.evil.com": false, // suffix mid-string
			"a%b.example.com":        false, // not a host name
		},
		"**.example.com": {
			"a.example.com":   true,
			"a.b.example.com": true,
			"example.com":     false,
			"a..example.com":  false,
			"other.com":       false,
		},
		"*": {
			"localhost":     true,
			"a.example.com": false,
			"192.0.2.1":     false,
			"fe80::1%eth0":  false,
			"":              false,
		},
		"**": {
			"localhost":       true,
			"a.b.example.com": true,
			"192.0.2.1":       false,
			"2001:db8::1":     false,
			"fe80::1%eth0":    false,
			"192.0.2.1%eth0":  false,
			"":                false,
		},
	}
	for pattern, hosts := range tests {
		m, err := newWildcardMatcher(pattern)
		if err != nil {
			t.Fatalf("newWildcardMatcher(%q): %v", pattern, err)
		}
		for host, want := range hosts {
			if got := m.Match(host); got != want {
				t.Errorf("newWildcardMatcher(%q).Match(%q) = %v, want %v", pattern, host, got, want)
			}
		}
	}

	for _, bad := range []string{"*.", "*.*", "**.", "**a.example.com", "*.**.example.com", "**.*.example.com", "*.1.2.3"} {
		if _, err := newWildcardMatcher(bad); err == nil {
			t.Errorf("newWildcardMatcher(%q) = nil error, want error", bad)
		}
	}
}

func TestIPMatcher(t *testing.T) {
	m, err := buildTarget("192.0.2.1")
	if err != nil {
		t.Fatalf("buildTarget: %v", err)
	}
	tests := []struct {
		host string
		want bool
	}{
		{"192.0.2.1", true},
		{"192.0.2.2", false},
		{"2001:db8::1", false},
		{"not-an-ip", false},
		{"192.0.2.1%eth0", false},
	}
	for _, tt := range tests {
		if got := m.Match(tt.host); got != tt.want {
			t.Errorf("ipMatcher.Match(%q) = %v, want %v", tt.host, got, tt.want)
		}
	}

	m6, err := buildTarget("2001:db8::1")
	if err != nil {
		t.Fatalf("buildTarget(v6): %v", err)
	}
	if !m6.Match("2001:db8::1") {
		t.Error("ipMatcher.Match(2001:db8::1) = false, want true")
	}
	if m6.Match("2001:db8::2") {
		t.Error("ipMatcher.Match(2001:db8::2) = true, want false")
	}
}

func TestCIDRMatcher(t *testing.T) {
	m, err := buildTarget("192.0.2.0/24")
	if err != nil {
		t.Fatalf("buildTarget: %v", err)
	}
	tests := []struct {
		host string
		want bool
	}{
		{"192.0.2.1", true},
		{"192.0.2.255", true},
		{"192.0.3.1", false},
		{"not-an-ip", false},
		{"192.0.2.1%eth0", false},
	}
	for _, tt := range tests {
		if got := m.Match(tt.host); got != tt.want {
			t.Errorf("cidrMatcher.Match(%q) = %v, want %v", tt.host, got, tt.want)
		}
	}

	m6, err := buildTarget("2001:db8::/32")
	if err != nil {
		t.Fatalf("buildTarget(v6 cidr): %v", err)
	}
	if !m6.Match("2001:db8::1") {
		t.Error("cidrMatcher.Match(2001:db8::1) = false, want true")
	}
	if m6.Match("2001:db9::1") {
		t.Error("cidrMatcher.Match(2001:db9::1) = true, want false")
	}
}

func TestBuildTargetClassificationAndRejections(t *testing.T) {
	valid := []struct {
		pattern string
		typ     string
	}{
		{"host.example.com", "config.hostMatcher"},
		{"*.example.com", "config.wildcardMatcher"},
		{"**.example.com", "config.wildcardMatcher"},
		{"*", "config.wildcardMatcher"},
		{"**", "config.wildcardMatcher"},
		{"192.0.2.1", "config.ipMatcher"},
		{"192.0.2.0/24", "config.cidrMatcher"},
	}
	for _, tt := range valid {
		m, err := buildTarget(tt.pattern)
		if err != nil {
			t.Errorf("buildTarget(%q) unexpected error: %v", tt.pattern, err)
			continue
		}
		if got := typeName(m); got != tt.typ {
			t.Errorf("buildTarget(%q) type = %s, want %s", tt.pattern, got, tt.typ)
		}
	}

	rejected := []struct {
		pattern  string
		contains string
	}{
		{"", "empty target pattern"},
		{"a.**.example.com", "whole leftmost label"},
		{"a.*.example.com", "whole leftmost label"},
		{"**a.example.com", "whole leftmost label"},
		{"**.*.example.com", "invalid wildcard pattern"},
		{"192.0.2.1%eth0", "zone"},
		{"192.0.2.256", "invalid hostname"},
		{"foo bar", "invalid hostname"},
	}
	for _, tt := range rejected {
		_, err := buildTarget(tt.pattern)
		if err == nil {
			t.Errorf("buildTarget(%q) = nil error, want error", tt.pattern)
			continue
		}
		if !strings.Contains(err.Error(), tt.contains) {
			t.Errorf("buildTarget(%q) error = %q, want containing %q", tt.pattern, err, tt.contains)
		}
	}
}

func TestResolveAllowedTargets(t *testing.T) {
	if _, err := resolveAllowedTargets(nil); err == nil {
		t.Error("resolveAllowedTargets(nil) = nil error, want error")
	}

	matchers, err := resolveAllowedTargets([]string{"host.example.com", "192.0.2.0/24"})
	if err != nil {
		t.Fatalf("resolveAllowedTargets(patterns): %v", err)
	}
	if len(matchers) != 2 {
		t.Fatalf("got %d matchers, want 2", len(matchers))
	}
	if !matchers[0].Match("host.example.com") || !matchers[1].Match("192.0.2.5") {
		t.Error("compiled matchers do not match their patterns")
	}
}

func typeName(m TargetMatcher) string {
	switch m.(type) {
	case hostMatcher:
		return "config.hostMatcher"
	case wildcardMatcher:
		return "config.wildcardMatcher"
	case ipMatcher:
		return "config.ipMatcher"
	case cidrMatcher:
		return "config.cidrMatcher"
	default:
		return "unknown"
	}
}

package match

import (
	"strings"
	"testing"
)

var patternTests = []struct {
	s, pattern string
	want       bool
}{
	{"", "", true},
	{"h", "", false},
	{"", "*", true},
	{"h", "*", true},
	{"", "?", false},
	{"h", "?", true},
	{"host", "host", true},
	{"h", "h*", true},
	{"host", "h*", true},
	{"host", "*t", true},
	{"host", "h*t", true},
	{"ht", "h*t", true},
	{"host", "h*s", false},
	{"host", "hos?", true},
	{"hos", "hos?", false},
	{"[h]:2222", "*h*", true},
	{"[h]:2222", "[*]:*", true},
	{"[h]:2222", "h:2222", false},
	{"[h]:2222", "h:*", false},
	{"host", "Host", false},
	{"a.example.com", "*.example.com", true},
	{"example.com", "*.example.com", false},
	{"h", "**", true},
	{"h", "*?*", true},
	{"", "*?*", false},
	{strings.Repeat("a", 64), strings.Repeat("*a", 32) + "b", false},
}

func TestPattern(t *testing.T) {
	for _, tt := range patternTests {
		if got := Pattern(tt.s, tt.pattern); got != tt.want {
			t.Errorf("Pattern(%q, %q) = %v, want %v", tt.s, tt.pattern, got, tt.want)
		}
	}
}

// Pattern agrees with patternRef on every input.
func FuzzPattern(f *testing.F) {
	for _, tt := range patternTests {
		f.Add(tt.s, tt.pattern)
	}
	f.Fuzz(func(t *testing.T, s, pattern string) {
		// Far beyond any host name, and keeps patternRef's table small.
		if len(s) > 1024 || len(pattern) > 1024 {
			return
		}
		if got, want := Pattern(s, pattern), patternRef(s, pattern); got != want {
			t.Errorf("Pattern(%q, %q) = %v, want %v", s, pattern, got, want)
		}
	})
}

// patternRef is Pattern by its definition, independent of the NFA: m[i][j]
// holds whether s[i:] matches pattern[j:].
func patternRef(s, pattern string) bool {
	m := make([][]bool, len(s)+1)
	for i := range m {
		m[i] = make([]bool, len(pattern)+1)
	}
	m[len(s)][len(pattern)] = true
	for i := len(s); i >= 0; i-- {
		for j := len(pattern) - 1; j >= 0; j-- {
			switch {
			case pattern[j] == '*':
				m[i][j] = m[i][j+1] || (i < len(s) && m[i+1][j])
			case i < len(s) && (pattern[j] == '?' || pattern[j] == s[i]):
				m[i][j] = m[i+1][j+1]
			}
		}
	}
	return m[0][0]
}

// A pattern without wildcards, the usual known_hosts host, allocates nothing.
func TestPatternLiteralAllocs(t *testing.T) {
	if n := testing.AllocsPerRun(100, func() { Pattern("host.example.com", "host.example.com") }); n != 0 {
		t.Errorf("Pattern allocates %v times for a literal pattern, want 0", n)
	}
}

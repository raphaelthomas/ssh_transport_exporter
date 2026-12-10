package knownhosts

import (
	"fmt"
	"testing"
	"time"

	"golang.org/x/crypto/ssh/knownhosts"
)

// BenchmarkLookup looks a host key up like a probe does, with Host, Lines and
// Check, in a known_hosts file of 10,000 lines for other hosts and the
// target's last. first is a target's first lookup, cached every later one.
func BenchmarkLookup(b *testing.B) {
	key := newSigner(b).PublicKey()
	for _, tt := range []struct {
		name string
		host func(string) string
	}{
		{"plain", func(h string) string { return h }},
		{"hashed", knownhosts.HashHostname},
	} {
		b.Run(tt.name, func(b *testing.B) {
			lines := make([]string, 0, 10_001)
			for i := range 10_000 {
				lines = append(lines, knownHostsLine(tt.host(fmt.Sprintf("host%d.example.com", i)), key))
			}
			lines = append(lines, knownHostsLine(tt.host("target.example.com"), key))
			db, err := Load(writeKnownHosts(b, lines))
			if err != nil {
				b.Fatal(err)
			}
			for _, first := range []bool{true, false} {
				name := "cached"
				if first {
					name = "first"
				}
				b.Run(name, func(b *testing.B) {
					for b.Loop() {
						if first {
							db.mu.Lock()
							clear(db.hosts)
							db.mu.Unlock()
						}
						target := db.Host("target.example.com:22")
						target.Lines()
						if err := target.Check(key, time.Now()); err != nil {
							b.Fatal(err)
						}
					}
				})
			}
		})
	}
}

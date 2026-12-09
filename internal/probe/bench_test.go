package probe

import (
	"context"
	"testing"
	"time"

	"github.com/raphaelthomas/ssh_transport_exporter/internal/sshtest"
)

// BenchmarkRun probes an in-process server over loopback, through key exchange
// and host key verification. The server's side of the key exchange runs in the
// same process and shows up in profiles too.
func BenchmarkRun(b *testing.B) {
	srv := sshtest.NewServer(b, sshtest.Options{})
	opts := Options{KnownHosts: acceptKey(b, srv.Addr, srv.HostKey)}
	run := func(b *testing.B) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if r := Run(ctx, srv.Addr, opts); !r.Success {
			b.Errorf("probe failed: %s: %s", r.ErrorPhase, r.ErrorReason)
		}
	}
	b.Run("sequential", func(b *testing.B) {
		for b.Loop() {
			run(b)
		}
	})
	b.Run("parallel", func(b *testing.B) {
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				run(b)
			}
		})
	})
}

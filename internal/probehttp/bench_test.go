package probehttp

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/raphaelthomas/ssh_transport_exporter/internal/config"
	"github.com/raphaelthomas/ssh_transport_exporter/internal/sshtest"
)

// BenchmarkHandler serves /probe for an in-process server: the probe, its
// metrics and their exposition.
func BenchmarkHandler(b *testing.B) {
	srv := sshtest.NewServer(b, sshtest.Options{})
	port := srv.Port(b)
	modules := map[string]config.Module{
		config.DefaultModuleName: testModule(b, "127.0.0.1", atoiOrFatal(b, port), []int{atoiOrFatal(b, port)}, srv.HostKey),
	}
	h := testHandler(10*time.Second, nil, modulePointer(modules))
	for b.Loop() {
		rec := httptest.NewRecorder()
		h(rec, httptest.NewRequest(http.MethodGet, "/probe?target=127.0.0.1:"+port, http.NoBody))
		if body := rec.Body.String(); rec.Code != http.StatusOK || !strings.Contains(body, "ssh_transport_success 1") {
			b.Fatalf("status = %d, want 200 and a successful probe; body:\n%s", rec.Code, body)
		}
	}
}

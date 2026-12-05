package probe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	xknownhosts "golang.org/x/crypto/ssh/knownhosts"
)

type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

func expiredContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	t.Cleanup(cancel)
	return ctx
}

func canceledContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

func TestClassifyDialError(t *testing.T) {
	tests := []struct {
		name string
		ctx  func(*testing.T) context.Context
		err  error
		want string
	}{
		{"timeout", nil, timeoutError{}, ErrReasonTimeout},
		{"connection refused", nil, syscall.ECONNREFUSED, ErrReasonConnectionRefused},
		{"no route to host", nil, syscall.EHOSTUNREACH, ErrReasonNoRouteToHost},
		{"network unreachable", nil, syscall.ENETUNREACH, ErrReasonNetworkUnreachable},
		{"reset before connect completed", nil, syscall.ECONNRESET, ErrReasonConnectionReset},
		{"dns failure", nil, &net.DNSError{Err: "no such host", Name: "nope"}, ErrReasonDNSFailure},
		{"wrapped connection refused", nil, fmt.Errorf("dial: %w", syscall.ECONNREFUSED), ErrReasonConnectionRefused},
		{"other", nil, errors.New("boom"), ErrReasonOther},
		{"expired context reports timeout", expiredContext, errors.New("boom"), ErrReasonTimeout},
		{"expired context outranks ErrClosed", expiredContext, net.ErrClosed, ErrReasonTimeout},
		{"canceled context reports canceled", canceledContext, errors.New("boom"), ErrReasonCanceled},
		{"canceled context outranks ErrClosed", canceledContext, net.ErrClosed, ErrReasonCanceled},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			if tt.ctx != nil {
				ctx = tt.ctx(t)
			}
			if got := classifyDialError(ctx, tt.err); got != tt.want {
				t.Errorf("classifyDialError(%v) = %q, want %q", tt.err, got, tt.want)
			}
		})
	}
}

func TestClassifyKexError(t *testing.T) {
	tests := []struct {
		name string
		ctx  func(*testing.T) context.Context
		err  error
		want string
	}{
		{"timeout", nil, timeoutError{}, ErrReasonTimeout},
		{"peer closed", nil, io.EOF, ErrReasonConnectionReset},
		{"peer closed mid-packet", nil, io.ErrUnexpectedEOF, ErrReasonConnectionReset},
		{"wrapped as by NewClientConn", nil, fmt.Errorf("ssh: handshake failed: %w", io.EOF), ErrReasonConnectionReset},
		{"peer reset", nil, syscall.ECONNRESET, ErrReasonConnectionReset},
		{"peer reset seen on write", nil, syscall.EPIPE, ErrReasonConnectionReset},
		{"peer reset in a net.OpError", nil, &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}, ErrReasonConnectionReset},
		{"own close without an expired context", nil, net.ErrClosed, ErrReasonOther},
		{"other", nil, errors.New("kex exploded"), ErrReasonOther},
		{"no common kex", nil, &ssh.AlgorithmNegotiationError{What: "key exchange"}, ErrReasonNoCommonKex},
		{"no common host key", nil, &ssh.AlgorithmNegotiationError{What: "host key"}, ErrReasonNoCommonHostKey},
		{"no common cipher client to server", nil, &ssh.AlgorithmNegotiationError{What: "client to server cipher"}, ErrReasonNoCommonCipher},
		{"no common cipher server to client", nil, &ssh.AlgorithmNegotiationError{What: "server to client cipher"}, ErrReasonNoCommonCipher},
		{"no common MAC client to server", nil, &ssh.AlgorithmNegotiationError{What: "client to server MAC"}, ErrReasonNoCommonMAC},
		{"no common MAC server to client", nil, &ssh.AlgorithmNegotiationError{What: "server to client MAC"}, ErrReasonNoCommonMAC},
		{"no common compression", nil, &ssh.AlgorithmNegotiationError{What: "client to server compression"}, ErrReasonNoCommonAlgorithm},
		{"wrapped no common host key", nil, fmt.Errorf("ssh: handshake failed: %w", &ssh.AlgorithmNegotiationError{What: "host key"}), ErrReasonNoCommonHostKey},
		{"expired context reports timeout", expiredContext, net.ErrClosed, ErrReasonTimeout},
		{"expired context outranks a generic error", expiredContext, errors.New("kex exploded"), ErrReasonTimeout},
		{"canceled context reports canceled", canceledContext, net.ErrClosed, ErrReasonCanceled},
		{"canceled context outranks a generic error", canceledContext, errors.New("kex exploded"), ErrReasonCanceled},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			if tt.ctx != nil {
				ctx = tt.ctx(t)
			}
			if got := classifyKexError(ctx, tt.err); got != tt.want {
				t.Errorf("classifyKexError(%v) = %q, want %q", tt.err, got, tt.want)
			}
		})
	}
}

func TestClassifyHostKeyVerifyError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{"unknown host (empty Want)", &xknownhosts.KeyError{}, ErrReasonServerHostKeyUnknown},
		{"mismatch (non-empty Want)", &xknownhosts.KeyError{Want: []xknownhosts.KnownKey{{}}}, ErrReasonServerHostKeyMismatch},
		{"revoked", &xknownhosts.RevokedError{}, ErrReasonServerHostKeyRevoked},
		{"wrapped mismatch", fmt.Errorf("verify: %w", &xknownhosts.KeyError{Want: []xknownhosts.KnownKey{{}}}), ErrReasonServerHostKeyMismatch},
		{"certificate CA unknown", fmt.Errorf("%w: %w", errHostCertificateCAUnknown, &xknownhosts.KeyError{}), ErrReasonServerHostCertificateCAUnknown},
		{"certificate not yet valid", fmt.Errorf("%w: %w", errHostCertificateNotYetValid, errors.New("ssh: cert is not yet valid")), ErrReasonServerHostCertificateNotYetValid},
		{"certificate expired", fmt.Errorf("%w: %w", errHostCertificateExpired, errors.New("ssh: cert has expired")), ErrReasonServerHostCertificateExpired},
		{"certificate principal not listed", fmt.Errorf("%w: %w", errHostCertificatePrincipalNotListed, errors.New("ssh: principal not in the set")), ErrReasonServerHostCertificatePrincipalNotListed},
		{"certificate signature algorithm disallowed", fmt.Errorf("%w: %w", errHostCertificateSignatureAlgorithmDisallowed, errors.New(`CA signature algorithm "ssh-rsa" not allowed`)), ErrReasonServerHostCertificateSignatureAlgorithmDisallowed},
		{"certificate invalid", fmt.Errorf("%w: %w", errHostCertificateInvalid, errors.New("ssh: certificate presented as a host key has type 1")), ErrReasonServerHostCertificateOther},
		{"certificate signature invalid", fmt.Errorf("%w: %w", errHostCertificateSignatureInvalid, errors.New("ssh: certificate signature does not verify")), ErrReasonServerHostCertificateSignatureInvalid},
		{"rejected", errors.New("nope"), ErrReasonServerHostKeyRejected},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := classifyHostKeyVerifyError(tt.err); got != tt.want {
				t.Errorf("classifyHostKeyVerifyError(%v) = %q, want %q", tt.err, got, tt.want)
			}
		})
	}
}

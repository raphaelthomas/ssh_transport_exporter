package probe

import (
	"context"
	"errors"
	"io"
	"net"
	"syscall"

	"golang.org/x/crypto/ssh"
	xknownhosts "golang.org/x/crypto/ssh/knownhosts"
)

func classifyHostKeyVerifyError(err error) string {
	if errors.Is(err, errHostCertificateSignatureInvalid) {
		return ErrReasonServerHostCertificateSignatureInvalid
	}
	switch {
	case errors.Is(err, errHostCertificateCAUnknown):
		return ErrReasonServerHostCertificateCAUnknown
	case errors.Is(err, errHostCertificateNotYetValid):
		return ErrReasonServerHostCertificateNotYetValid
	case errors.Is(err, errHostCertificateExpired):
		return ErrReasonServerHostCertificateExpired
	case errors.Is(err, errHostCertificatePrincipalNotListed):
		return ErrReasonServerHostCertificatePrincipalNotListed
	case errors.Is(err, errHostCertificateSignatureAlgorithmDisallowed):
		return ErrReasonServerHostCertificateSignatureAlgorithmDisallowed
	case errors.Is(err, errHostCertificateInvalid):
		return ErrReasonServerHostCertificateOther
	}

	if keyErr, ok := errors.AsType[*xknownhosts.KeyError](err); ok {
		if len(keyErr.Want) == 0 {
			return ErrReasonServerHostKeyUnknown
		}
		return ErrReasonServerHostKeyMismatch
	}

	if _, ok := errors.AsType[*xknownhosts.RevokedError](err); ok {
		return ErrReasonServerHostKeyRevoked
	}

	return ErrReasonServerHostKeyRejected
}

// classifyContextError reports the probe's own timeout or cancellation, so it is not
// misreported as the connection error it caused.
func classifyContextError(ctx context.Context) string {
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return ErrReasonTimeout
	case errors.Is(ctx.Err(), context.Canceled):
		return ErrReasonCanceled
	default:
		return ""
	}
}

func classifyDialError(ctx context.Context, err error) string {
	if reason := classifyContextError(ctx); reason != "" {
		return reason
	}

	if netErr, ok := errors.AsType[net.Error](err); ok && netErr.Timeout() {
		return ErrReasonTimeout
	}

	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return ErrReasonConnectionRefused
	case errors.Is(err, syscall.EHOSTUNREACH):
		return ErrReasonNoRouteToHost
	case errors.Is(err, syscall.ENETUNREACH):
		return ErrReasonNetworkUnreachable
	case errors.Is(err, syscall.ECONNRESET):
		return ErrReasonConnectionReset
	}

	if _, ok := errors.AsType[*net.DNSError](err); ok {
		return ErrReasonDNSFailure
	}

	return ErrReasonOther
}

func classifyKexError(ctx context.Context, err error) string {
	if reason := classifyContextError(ctx); reason != "" {
		return reason
	}

	if negErr, ok := errors.AsType[*ssh.AlgorithmNegotiationError](err); ok {
		return classifyNegotiationError(negErr)
	}

	if netErr, ok := errors.AsType[net.Error](err); ok && netErr.Timeout() {
		return ErrReasonTimeout
	}
	// EOF and RST are not told apart: which one arrives depends on timing.
	switch {
	case errors.Is(err, io.EOF),
		errors.Is(err, io.ErrUnexpectedEOF),
		errors.Is(err, syscall.ECONNRESET),
		errors.Is(err, syscall.EPIPE):
		return ErrReasonConnectionReset
	}
	return ErrReasonOther
}

// classifyNegotiationError maps What, as set by x/crypto's findAgreedAlgorithms,
// to a reason; an unknown What still proves a failed negotiation.
func classifyNegotiationError(err *ssh.AlgorithmNegotiationError) string {
	switch err.What {
	case "key exchange":
		return ErrReasonNoCommonKex
	case "host key":
		return ErrReasonNoCommonHostKey
	case "client to server cipher", "server to client cipher":
		return ErrReasonNoCommonCipher
	case "client to server MAC", "server to client MAC":
		return ErrReasonNoCommonMAC
	default:
		return ErrReasonNoCommonAlgorithm
	}
}

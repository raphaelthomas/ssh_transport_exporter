package probe

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"math"
	"net"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"
	xknownhosts "golang.org/x/crypto/ssh/knownhosts"

	"github.com/raphaelthomas/ssh_transport_exporter/internal/knownhosts"
	"github.com/raphaelthomas/ssh_transport_exporter/internal/match"
	"github.com/raphaelthomas/ssh_transport_exporter/internal/profile"
)

// Why an SSH host certificate didn't verify through its CA.
var (
	errHostCertificateCAUnknown                    = errors.New("host certificate CA is not trusted for the host")
	errHostCertificateNotYetValid                  = errors.New("host certificate is not yet valid")
	errHostCertificateExpired                      = errors.New("host certificate has expired")
	errHostCertificatePrincipalNotListed           = errors.New("host is not a listed principal of the host certificate")
	errHostCertificateSignatureAlgorithmDisallowed = errors.New("host certificate CA signature algorithm is not allowed")
	errHostCertificateInvalid                      = errors.New("host certificate from a trusted CA is invalid")
)

// errHostCertificateSignatureInvalid marks an SSH host certificate whose CA signature doesn't verify.
var errHostCertificateSignatureInvalid = errors.New("host certificate CA signature does not verify")

// hostCertKeyTypes maps each host certificate algorithm x/crypto accepts to the
// type of the key inside the certificate.
var hostCertKeyTypes = map[string]string{
	ssh.CertAlgoED25519v01:     ssh.KeyAlgoED25519,
	ssh.CertAlgoECDSA256v01:    ssh.KeyAlgoECDSA256,
	ssh.CertAlgoECDSA384v01:    ssh.KeyAlgoECDSA384,
	ssh.CertAlgoECDSA521v01:    ssh.KeyAlgoECDSA521,
	ssh.CertAlgoRSASHA512v01:   ssh.KeyAlgoRSA,
	ssh.CertAlgoRSASHA256v01:   ssh.KeyAlgoRSA,
	ssh.CertAlgoRSAv01:         ssh.KeyAlgoRSA,
	ssh.CertAlgoMLDSA44v01Go:   ssh.KeyAlgoMLDSA44,
	ssh.CertAlgoMLDSA65v01Go:   ssh.KeyAlgoMLDSA65,
	ssh.CertAlgoMLDSA87v01Go:   ssh.KeyAlgoMLDSA87,
	ssh.CertAlgoMLDSA44Ed25519: ssh.KeyAlgoMLDSA44Ed25519,
}

// hostKeyTypes maps each plain host key algorithm x/crypto accepts to the type
// of the key it verifies with.
var hostKeyTypes = map[string]string{
	ssh.KeyAlgoED25519:        ssh.KeyAlgoED25519,
	ssh.KeyAlgoECDSA256:       ssh.KeyAlgoECDSA256,
	ssh.KeyAlgoECDSA384:       ssh.KeyAlgoECDSA384,
	ssh.KeyAlgoECDSA521:       ssh.KeyAlgoECDSA521,
	ssh.KeyAlgoRSASHA512:      ssh.KeyAlgoRSA,
	ssh.KeyAlgoRSASHA256:      ssh.KeyAlgoRSA,
	ssh.KeyAlgoRSA:            ssh.KeyAlgoRSA,
	ssh.KeyAlgoMLDSA44:        ssh.KeyAlgoMLDSA44,
	ssh.KeyAlgoMLDSA65:        ssh.KeyAlgoMLDSA65,
	ssh.KeyAlgoMLDSA87:        ssh.KeyAlgoMLDSA87,
	ssh.KeyAlgoMLDSA44Ed25519: ssh.KeyAlgoMLDSA44Ed25519,
}

// keyType returns the type of the key a host key algorithm verifies with; for
// a certificate algorithm, that of the key inside it.
func keyType(alg string) string {
	if t, ok := hostCertKeyTypes[alg]; ok {
		return t
	}
	return hostKeyTypes[alg]
}

// orderHostKeyAlgorithms orders algorithms like OpenSSH's order_hostkeyalgs:
// those whose key type lines lists for the host come first.
func orderHostKeyAlgorithms(algorithms []string, lines []knownhosts.Line) []string {
	// Like OpenSSH, only the first plain line of a type counts, and only if its
	// key isn't revoked. A line holding a certificate has no plain key type.
	listed := make(map[string]bool)
	ca := false
	for _, l := range lines {
		if l.CertAuthority {
			ca = true
			continue
		}
		if _, seen := listed[l.Key.Type()]; !seen {
			listed[l.Key.Type()] = !l.Revoked
		}
	}
	if len(algorithms) == 0 || listed[keyType(algorithms[0])] {
		return algorithms
	}
	var first, last []string
	for _, alg := range algorithms {
		_, cert := hostCertKeyTypes[alg]
		if (ca && cert) || listed[keyType(alg)] {
			first = append(first, alg)
		} else {
			last = append(last, alg)
		}
	}
	return append(first, last...)
}

// verifyHostKey checks key against known_hosts like OpenSSH's check_host_key and
// returns which listed key verified it and, for the plain key inside a host
// certificate, why the certificate didn't. An invalid SSH host certificate falls
// back to the host key inside it, if p.PlainKeyFallback. A bad CA signature, or
// a @revoked key or CA, fails without fallback. kh is what known_hosts lists
// for hostname, lines are kh's; every check judges validity at now.
func verifyHostKey(kh knownhosts.Host, lines []knownhosts.Line, p *profile.Profile, hostname string, key ssh.PublicKey, now time.Time) (verifiedBy string, certificateErr, err error) {
	check := func(k ssh.PublicKey) error { return kh.Check(k, now) }

	listed := func(k ssh.PublicKey, ca bool) bool {
		_, ok := firstLine(lines, k, func(l knownhosts.Line) bool { return l.CertAuthority == ca })
		return ok
	}
	// OpenSSH looks a plain host key up on plain lines only, x/crypto on all.
	checkPlain := func(k ssh.PublicKey) error {
		err := check(k)
		if _, ok := errors.AsType[*xknownhosts.KeyError](err); p.CALinesMatchPlainKeys || (err != nil && !ok) {
			return err
		}
		if err == nil && listed(k, false) {
			return nil
		}
		keyErr := &xknownhosts.KeyError{}
		for _, l := range lines {
			if !l.CertAuthority {
				keyErr.Want = append(keyErr.Want, l.KnownKey)
			}
		}
		return keyErr
	}

	// Check a plain host key directly.
	cert, ok := key.(*ssh.Certificate)
	if !ok {
		if err := checkPlain(key); err != nil {
			return "", nil, err
		}
		return VerifiedByPlainKey, nil, nil
	}
	// OpenSSH rejects a bad CA signature when parsing the key, before known_hosts.
	if err := verifyCertSignature(cert); err != nil {
		return "", nil, err
	}
	// Run dials hostname, so it has a port.
	host, _, _ := net.SplitHostPort(hostname)
	certErr := check(cert)
	// Checking the CA as a host key tells whether it is @revoked or listed, but
	// also passes on a plain line; OpenSSH trusts only a @cert-authority line.
	caErr := check(cert.SignatureKey)
	if _, ok := errors.AsType[*xknownhosts.RevokedError](caErr); ok {
		return "", nil, caErr
	}
	caTrusted := caErr == nil && listed(cert.SignatureKey, true)
	// x/crypto matches principals exactly, OpenSSH 10.3 to 10.6 as patterns:
	// check again with the principal that matches. x/crypto can't check a
	// certificate without principals at all.
	if certErr != nil && cert.CertType == ssh.HostCert && caTrusted {
		isRevoked := func(c *ssh.Certificate) bool {
			_, ok := errors.AsType[*xknownhosts.RevokedError](check(c.Key))
			return ok
		}
		if principal := hostCertPrincipal(cert, host, p.WildcardPrincipals); principal != "" {
			checker := ssh.CertChecker{IsRevoked: isRevoked, Clock: func() time.Time { return now }}
			certErr = checker.CheckCert(principal, cert)
		} else if len(cert.ValidPrincipals) == 0 && !p.RequirePrincipals {
			certErr = checkCertWithoutPrincipals(cert, isRevoked, now.Unix())
		}
	}
	// Validate the certificate like OpenSSH, including its CA signature algorithm.
	// Only a @cert-authority line makes the CA trusted, whatever kh's Check says.
	if certErr == nil && !caTrusted {
		certErr = errors.New("CA not listed on a @cert-authority line")
	}
	if certErr == nil {
		if slices.Contains(p.CASignatureAlgorithms, cert.Signature.Format) {
			return VerifiedByCAKey, nil, nil
		}
		certErr = fmt.Errorf("CA signature algorithm %q not allowed", cert.Signature.Format)
	}
	hostCertErr := hostCertificateError(cert, host, certErr, caTrusted, p, now.Unix())
	// Without fallback, a @revoked key inside the certificate still fails as revoked.
	if !p.PlainKeyFallback {
		err := check(cert.Key)
		if _, ok := errors.AsType[*xknownhosts.RevokedError](err); ok {
			return "", nil, err
		}
		return "", nil, hostCertErr
	}
	// Fall back to the host key inside the certificate.
	plainErr := checkPlain(cert.Key)
	if plainErr == nil {
		return VerifiedByPlainKey, hostCertErr, nil
	}
	if _, ok := errors.AsType[*xknownhosts.KeyError](plainErr); ok && caTrusted {
		return "", nil, hostCertErr
	}
	return "", nil, plainErr
}

// decidingLine returns the known_hosts line that decided the verification of
// key, like OpenSSH's "Found key in" and "Offending key in", or false for none.
// verifiedBy and err are verifyHostKey's, which looked a plain host key up on
// @cert-authority lines, too, if caLinesMatchPlainKeys.
func decidingLine(lines []knownhosts.Line, caLinesMatchPlainKeys bool, key ssh.PublicKey, verifiedBy string, err error) (xknownhosts.KnownKey, bool) {
	caLine := func(l knownhosts.Line) bool { return l.CertAuthority }
	plainLine := func(l knownhosts.Line) bool { return !l.CertAuthority || caLinesMatchPlainKeys }
	cert, _ := key.(*ssh.Certificate)
	switch verifiedBy {
	case VerifiedByCAKey:
		return firstLine(lines, cert.SignatureKey, caLine)
	case VerifiedByPlainKey:
		if cert != nil {
			key = cert.Key
		}
		return firstLine(lines, key, plainLine)
	}
	if revoked, ok := errors.AsType[*xknownhosts.RevokedError](err); ok {
		return revoked.Revoked, true
	}
	switch classifyHostKeyVerifyError(err) {
	case ErrReasonServerHostKeyMismatch:
		// Like OpenSSH, which reports the last plain line that didn't match.
		for _, l := range slices.Backward(lines) {
			if plainLine(l) {
				return l.KnownKey, true
			}
		}
	case ErrReasonServerHostCertificateNotYetValid, ErrReasonServerHostCertificateExpired,
		ErrReasonServerHostCertificatePrincipalNotListed, ErrReasonServerHostCertificateSignatureAlgorithmDisallowed,
		ErrReasonServerHostCertificateOther:
		return firstLine(lines, cert.SignatureKey, caLine)
	}
	return xknownhosts.KnownKey{}, false
}

// firstLine returns the first of lines that lists k, among those kind accepts.
func firstLine(lines []knownhosts.Line, k ssh.PublicKey, kind func(knownhosts.Line) bool) (xknownhosts.KnownKey, bool) {
	i := slices.IndexFunc(lines, func(l knownhosts.Line) bool {
		return kind(l) && bytes.Equal(l.Key.Marshal(), k.Marshal())
	})
	if i < 0 {
		return xknownhosts.KnownKey{}, false
	}
	return lines[i].KnownKey, true
}

// hostCertificateError tells why cert didn't verify through its CA, in the order
// of OpenSSH's check_host_key and sshkey_cert_check_host. certErr is the result
// of checking cert, caTrusted whether a @cert-authority line lists its CA; the
// certificate's fields only name the reason.
func hostCertificateError(cert *ssh.Certificate, host string, certErr error, caTrusted bool, p *profile.Profile, now int64) error {
	var reason error
	switch {
	case !caTrusted:
		reason = errHostCertificateCAUnknown
	case cert.CertType != ssh.HostCert:
		reason = errHostCertificateInvalid
	case certNotYetValid(cert, now):
		reason = errHostCertificateNotYetValid
	case certExpired(cert, now):
		reason = errHostCertificateExpired
	case hostCertPrincipal(cert, host, p.WildcardPrincipals) == "" && (len(cert.ValidPrincipals) > 0 || p.RequirePrincipals):
		reason = errHostCertificatePrincipalNotListed
	case len(cert.CriticalOptions) > 0:
		reason = errHostCertificateInvalid
	case !slices.Contains(p.CASignatureAlgorithms, cert.Signature.Format):
		reason = errHostCertificateSignatureAlgorithmDisallowed
	default:
		reason = errHostCertificateInvalid
	}
	return fmt.Errorf("%w: %w", reason, certErr)
}

// hostCertPrincipal returns the first of cert's principals that equals host, or
// with wildcards matches it like OpenSSH's match_pattern, or "" if none does.
func hostCertPrincipal(cert *ssh.Certificate, host string, wildcards bool) string {
	for _, p := range cert.ValidPrincipals {
		if p == host || wildcards && match.Pattern(host, p) {
			return p
		}
	}
	return ""
}

// checkCertWithoutPrincipals checks a host certificate without principals like
// CheckCert would, if it could; verifyCertSignature checked its CA signature.
func checkCertWithoutPrincipals(cert *ssh.Certificate, isRevoked func(*ssh.Certificate) bool, now int64) error {
	switch {
	case isRevoked(cert):
		return errors.New("certificate revoked")
	case certNotYetValid(cert, now):
		return errors.New("certificate not yet valid")
	case certExpired(cert, now):
		return errors.New("certificate expired")
	case len(cert.CriticalOptions) > 0:
		return errors.New("certificate has critical options")
	}
	return nil
}

// certNotYetValid and certExpired read a host certificate's bounds like
// x/crypto's CheckCert, which decides whenever a certificate has principals:
// past the largest int64, ValidAfter is never reached, and ValidBefore has
// passed unless it is ssh.CertTimeInfinity. OpenSSH compares unsigned and
// accepts such a ValidBefore; only hand-crafted certificates have one, so no key
// switches it.
func certNotYetValid(cert *ssh.Certificate, now int64) bool {
	if cert.ValidAfter > math.MaxInt64 {
		return true
	}
	return now < int64(cert.ValidAfter)
}

func certExpired(cert *ssh.Certificate, now int64) bool {
	if cert.ValidBefore == ssh.CertTimeInfinity {
		return false
	}
	if cert.ValidBefore > math.MaxInt64 {
		return true
	}
	return now >= int64(cert.ValidBefore)
}

// verifyCertSignature checks only cert's CA signature, by calling CheckCert with
// cert's own principal, critical options and valid-after time, so that nothing
// else can fail. A certificate without principals or validity window can't be
// set up that way; it verifies the signature itself.
func verifyCertSignature(cert *ssh.Certificate) error {
	i := slices.IndexFunc(cert.ValidPrincipals, func(p string) bool { return p != "" })
	inWindow := cert.ValidBefore == ssh.CertTimeInfinity ||
		(cert.ValidBefore > cert.ValidAfter && cert.ValidBefore <= math.MaxInt64)
	if i < 0 || !inWindow || cert.ValidAfter > math.MaxInt64 {
		// The CA signs the certificate up to its last field, the signature.
		// Unlike CheckCert, Verify requires user presence on an sk-* CA's signature.
		signed := cert.Marshal()
		signed = signed[:len(signed)-4-len(ssh.Marshal(cert.Signature))]
		if err := cert.SignatureKey.Verify(signed, cert.Signature); err != nil {
			return fmt.Errorf("%w: %w", errHostCertificateSignatureInvalid, err)
		}
		return nil
	}
	now := time.Unix(int64(cert.ValidAfter), 0)
	checker := ssh.CertChecker{
		Clock:                    func() time.Time { return now },
		SupportedCriticalOptions: slices.Collect(maps.Keys(cert.CriticalOptions)),
	}
	if err := checker.CheckCert(cert.ValidPrincipals[i], cert); err != nil {
		return fmt.Errorf("%w: %w", errHostCertificateSignatureInvalid, err)
	}
	return nil
}

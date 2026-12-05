package probe

import (
	"bytes"
	"errors"
	"fmt"
)

// maxIdentificationLen is the RFC 4253, section 4.2 limit, including the CR LF.
const maxIdentificationLen = 255

// ServerIdentification is the server's identification string, split into its
// RFC 4253, section 4.2 fields.
type ServerIdentification struct {
	String          string
	ProtoVersion    string
	SoftwareVersion string
	Comments        string
	RFCConformant   bool
}

// parseServerIdentification splits raw into its fields. An error means raw
// cannot be parsed and must not be exported, since it is untrusted input that
// ends up in label values.
func parseServerIdentification(raw []byte) (ServerIdentification, error) {
	if len(raw) > maxIdentificationLen {
		return ServerIdentification{}, fmt.Errorf("longer than %d characters", maxIdentificationLen)
	}

	// RFC 4253, section 5.1 defines 2.0 and 1.99 as the only protoversions.
	var proto string
	var rest []byte
	for _, v := range []string{"2.0", "1.99"} {
		if r, ok := bytes.CutPrefix(raw, []byte("SSH-"+v+"-")); ok {
			proto, rest = v, r
			break
		}
	}
	if proto == "" {
		return ServerIdentification{}, errors.New(`does not start with "SSH-2.0-" or "SSH-1.99-"`)
	}

	for _, c := range rest {
		if c < 0x20 || c > 0x7e {
			return ServerIdentification{}, errors.New("contains characters other than printable US-ASCII")
		}
	}

	// softwareversion runs up to the optional comments, and must be present.
	software, comments, _ := bytes.Cut(rest, []byte{' '})
	if len(software) == 0 {
		return ServerIdentification{}, errors.New("softwareversion is empty")
	}

	return ServerIdentification{
		String:          string(raw),
		ProtoVersion:    proto,
		SoftwareVersion: string(software),
		Comments:        string(comments),
		// raw comes without the CR LF the length limit includes. Servers in the
		// wild put a minus in softwareversion (e.g. "Cisco-1.25"), so it is
		// parsed and exported, just not RFC conformant.
		RFCConformant: len(raw) <= maxIdentificationLen-len("\r\n") && !bytes.ContainsRune(software, '-'),
	}, nil
}

func (s ServerIdentification) withoutComments() ServerIdentification {
	s.String = "SSH-" + s.ProtoVersion + "-" + s.SoftwareVersion
	s.Comments = ""
	return s
}

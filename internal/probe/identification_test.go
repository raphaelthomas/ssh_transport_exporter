package probe

import (
	"bytes"
	"strings"
	"testing"
)

func TestParseServerIdentification(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    ServerIdentification
		wantErr bool
	}{
		{"normal", "SSH-2.0-OpenSSH_9.6", ServerIdentification{"SSH-2.0-OpenSSH_9.6", "2.0", "OpenSSH_9.6", "", true}, false},
		{"with comments", "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5", ServerIdentification{"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5", "2.0", "OpenSSH_9.6p1", "Ubuntu-3ubuntu13.5", true}, false},
		{"comments containing spaces", "SSH-2.0-Foo_1.0 a b c", ServerIdentification{"SSH-2.0-Foo_1.0 a b c", "2.0", "Foo_1.0", "a b c", true}, false},
		{"1.99 protoversion", "SSH-1.99-OpenSSH_9.6", ServerIdentification{"SSH-1.99-OpenSSH_9.6", "1.99", "OpenSSH_9.6", "", true}, false},
		{"minus in softwareversion", "SSH-2.0-Cisco-1.25", ServerIdentification{"SSH-2.0-Cisco-1.25", "2.0", "Cisco-1.25", "", false}, false},
		{"empty", "", ServerIdentification{}, true},
		{"missing prefix", "OpenSSH_9.6", ServerIdentification{}, true},
		{"unsupported protoversion", "SSH-1.5-OpenSSH_9.6", ServerIdentification{}, true},
		{"empty softwareversion", "SSH-2.0-", ServerIdentification{}, true},
		{"comments without softwareversion", "SSH-2.0- Ubuntu", ServerIdentification{}, true},
		{"control chars", "SSH-2.0-\x00\x01\x1fTest", ServerIdentification{}, true},
		{"del char", "SSH-2.0-Test\x7f", ServerIdentification{}, true},
		{"tab and newline", "SSH-2.0-Te\tst\n", ServerIdentification{}, true},
		{"invalid utf8", "SSH-2.0-Test\xff", ServerIdentification{}, true},
		{"non-ascii", "SSH-2.0-café", ServerIdentification{}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseServerIdentification([]byte(tt.in))
			if got != tt.want || (err != nil) != tt.wantErr {
				t.Errorf("parseServerIdentification(%q) = %+v, %v, want %+v, error %t", tt.in, got, err, tt.want, tt.wantErr)
			}
		})
	}
}

func TestServerIdentificationWithoutComments(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"comments dropped", "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u10", "SSH-2.0-OpenSSH_9.2p1"},
		{"no comments is unchanged", "SSH-2.0-OpenSSH_9.6", "SSH-2.0-OpenSSH_9.6"},
		{"comments containing spaces", "SSH-2.0-Foo_1.0 a b c", "SSH-2.0-Foo_1.0"},
		{"empty comments after trailing space", "SSH-2.0-Foo_1.0 ", "SSH-2.0-Foo_1.0"},
		{"1.99 protoversion kept", "SSH-1.99-Foo_1.0 bar", "SSH-1.99-Foo_1.0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ident, err := parseServerIdentification([]byte(tt.in))
			if err != nil {
				t.Fatalf("parseServerIdentification(%q): %v", tt.in, err)
			}
			got := ident.withoutComments()
			if got.String != tt.want || got.Comments != "" {
				t.Errorf("withoutComments() = %q, comments %q, want %q, no comments", got.String, got.Comments, tt.want)
			}
		})
	}
}

func TestParseServerIdentificationLengthLimit(t *testing.T) {
	for _, tt := range []struct {
		length            int
		wantRFCConformant bool
		wantErr           bool
	}{
		{253, true, false},
		{254, false, false},
		{255, false, false},
		{256, false, true},
	} {
		raw := "SSH-2.0-" + strings.Repeat("a", tt.length-len("SSH-2.0-"))
		ident, err := parseServerIdentification([]byte(raw))
		if ident.RFCConformant != tt.wantRFCConformant || (err != nil) != tt.wantErr {
			t.Errorf("length %d: got %t, %v, want %t, error %t", tt.length, ident.RFCConformant, err, tt.wantRFCConformant, tt.wantErr)
		}
	}
}

// Whatever a server sends, in whatever reads it arrives, the identification
// string is the same, and parses only into label values of printable US-ASCII.
func FuzzServerIdentification(f *testing.F) {
	for _, s := range []string{
		"SSH-2.0-OpenSSH_9.6\r\n",
		"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n",
		"Hello\r\nSSH\r\nSSH-2.0-Foo_1.0\r\n\x00\x00\x00\x0c",
		"Not SSH-2.0-Foo\r\nSSH-1.99-Cisco-1.25\n",
		"SSH-2.0-Te\rst\r\n",
		"SSH-2.0-Test\x7f\r\n",
		"SSH-2.0-" + strings.Repeat("a", 300) + "\r\n",
	} {
		f.Add([]byte(s), []byte{1, 3, 0, 7})
	}
	// cuts holds the length of each read; past its end, one read takes the rest.
	f.Fuzz(func(t *testing.T, stream, cuts []byte) {
		whole := &identificationWatcher{}
		whole.scan(stream)

		chunked := &identificationWatcher{}
		rest := stream
		for i := 0; len(rest) > 0 && chunked.received.Load() == nil; i++ {
			n := len(rest)
			if i < len(cuts) {
				n = min(n, int(cuts[i]))
			}
			chunked.scan(rest[:n])
			rest = rest[n:]
		}

		if (whole.received.Load() == nil) != (chunked.received.Load() == nil) || !bytes.Equal(whole.identification, chunked.identification) {
			t.Fatalf("read whole: %q, read in pieces of %v: %q", whole.identification, cuts, chunked.identification)
		}
		if whole.received.Load() == nil {
			return
		}
		ident, err := parseServerIdentification(whole.identification)
		if err != nil {
			return
		}
		for _, v := range []string{ident.String, ident.ProtoVersion, ident.SoftwareVersion, ident.Comments} {
			if len(v) > maxIdentificationLen || strings.ContainsFunc(v, func(r rune) bool { return r < 0x20 || r > 0x7e }) {
				t.Errorf("label value %q is not at most %d printable US-ASCII characters", v, maxIdentificationLen)
			}
		}
		if ident.SoftwareVersion == "" || strings.Contains(ident.SoftwareVersion, " ") {
			t.Errorf("softwareversion %q is empty or contains a space", ident.SoftwareVersion)
		}
		if !strings.HasPrefix(ident.String, ident.withoutComments().String) {
			t.Errorf("%q without comments, %q, is not a prefix", ident.String, ident.withoutComments().String)
		}
	})
}

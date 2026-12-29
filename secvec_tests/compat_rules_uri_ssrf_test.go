package secvec_tests

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func TestAuthorityBoundariesAcrossTracks(t *testing.T) {

	for _, reader := range actionProfiles(t, secvec.PayloadActionOptions{InlineDecode: true, Base64: true, Morphology: true, Sketch12: true}) {
		const address = "http://localhost/path"
		// The authority already active at the second separator consumes the
		// terminal backslash. A query boundary parks it before that byte.
		const nested = "http:\\3210177542.catalog.example"
		for _, c := range []struct {
			text        string
			track       ragel.TrackKind
			ssrf, redir int32
		}{
			{"z://" + nested, ragel.TrackRaw, 0, 92},
			{"z://example.invalid?x" + nested, ragel.TrackRaw, 92, 0},
			{"z://[::1]" + nested, ragel.TrackRaw, 96, 92},
			{"https://example.invalid", ragel.TrackRaw, 0, 0},
			{"http%3A%2F%2Flocalhost", ragel.TrackDecoded, 86, 0},
			{"%41" + strings.Repeat("a", 1403) + address, ragel.TrackDecoded, 86, 0},
			{base64.StdEncoding.EncodeToString([]byte(address)), ragel.TrackBase64, 86, 0},
			{"//example.invalid/?x=//localhost", ragel.TrackRaw, 86, 0},
			{"https:\\/example.invalid", ragel.TrackRaw, 0, 0},
			{"https://", ragel.TrackRaw, 0, 0},
		} {
			if err := reader.Scan([]byte(c.text), func(a ragel.FlowActions) {
				ssrf := namedRegister(t, a, c.track, "obf_ssrf_risk")
				redir := namedRegister(t, a, c.track, "obf_redir_risk")
				if ssrf != c.ssrf || redir != c.redir {
					t.Errorf("track %d input %.72q got %d/%d want %d/%d", c.track, c.text, ssrf, redir, c.ssrf, c.redir)
				}
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestRedirectTrackSymbols(t *testing.T) {

	const host = "//ReDirect.example.invalid/path"
	for _, morph := range []bool{true, false} {
		for _, reader := range actionProfiles(t, secvec.PayloadActionOptions{InlineDecode: true, Base64: true, Morphology: morph}) {
			for _, tt := range []struct {
				input string
				track ragel.TrackKind
				want  int32
			}{
				{host, ragel.TrackRaw, 92},
				{"goto=\t" + host, ragel.TrackRaw, 92},
				{"//a<b@c>d@redirect.example.invalid/path", ragel.TrackRaw, 92},
				{"//a<b@redirect.example.invalid/path>", ragel.TrackRaw, 0},
				{host + "%27", ragel.TrackRaw, 92},
				{host + "%27", ragel.TrackDecoded, 0},
				{"%2F%2Fredirect.example.invalid%2Fpath", ragel.TrackDecoded, 92},
				{base64.StdEncoding.EncodeToString([]byte(host)), ragel.TrackBase64, 92},
				{base64.StdEncoding.EncodeToString([]byte(host + "'")), ragel.TrackBase64, 0},
			} {
				if err := reader.Scan([]byte(tt.input), func(a ragel.FlowActions) {
					if got := namedRegister(t, a, tt.track, "bare_open_redir_score"); got != tt.want {
						t.Errorf("morph=%t track=%d input=%q got %d want %d", morph, tt.track, tt.input, got, tt.want)
					}
				}); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
}

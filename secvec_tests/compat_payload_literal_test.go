package secvec_tests

import (
	"regexp"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

var literalRefs = []struct {
	name     string
	shape    secvec.ContentShape
	re       *regexp.Regexp
	examples []string
}{
	{"time", secvec.ShapeTimestampMember, regexp.MustCompile(`^"[a-zA-Z][a-zA-Z_0-9]{0,62}":[ \t]*"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(Z|[+-]\d{2}:\d{2})",?$`), []string{
		`"created": "2026-05-20T03:28:19+08:00",`, `"Time3":"2026-05-20T03:28:19Z"`, `"issued_at":"2026-05-20T03:28:19-04:30"`}},
	{"quantity", secvec.ShapeQuantityLabel, regexp.MustCompile(`^\{[a-zA-Z][a-zA-Z_0-9]{0,62}\} / \{[a-zA-Z][a-zA-Z_0-9]{0,62}\} \pL+$`), []string{
		"{count} / {total} files", "{now} / {max} 条", "{x} / {lim_2} 秒"}},
	{"component", secvec.ShapeExportedProperties, regexp.MustCompile(`^<script>[ \t\r\n]*(export[ \t]+(let[ \t]+[a-zA-Z_]\w*[ \t\r\n]*|(?:let|const)[ \t]+[a-zA-Z_]\w*[ \t\r\n]*=[ \t\r\n]*(true|false|null|\d+|"[\w -]*"|'[\w -]*'|\[\]|\{\})[ \t\r\n]*);[ \t\r\n]*)+</script>$`), []string{
		`<script>export let caption;</script>`,
		`<script>export const size = 25; export let open = false;</script>`,
		"<script>\nexport let firstName = 'Blue team';\n export const data_2=[];\n</script>"}},
}

func literalProbe(t testing.TB, b []byte, match secvec.ContentShape, want bool) {
	t.Helper()

	for _, reader := range literalReaders(t) {
		r := readLiteral(t, reader, b)
		profile := r.profile
		expected := secvec.ContentShape(0)
		if want {
			expected = match
		}
		if got := profile.Shape & (secvec.ShapeTimestampMember | secvec.ShapeQuantityLabel | secvec.ShapeExportedProperties); got != expected {
			t.Fatalf("bad shape %v for %q (%v)", profile.Shape, b, r.stats.HasDecoded)
		}
		label, unrelated := secvec.ClassCMDi, secvec.ClassXSS
		if match == secvec.ShapeExportedProperties {
			label, unrelated = unrelated, label
		}
		if got := r.claim.Explains(secvec.LiteralSignals{}, label); got != want {
			t.Fatalf("bad interpretation %v for %q (dec=%v chains=%x)", got, b, r.stats.HasDecoded, r.claim.RawChains)
		}
		if r.claim.Explains(secvec.LiteralSignals{Active: 1}, label) || r.claim.Explains(secvec.LiteralSignals{}, unrelated) {
			t.Fatal("consumed unrelated signal")
		}
	}
}

func TestStaticContent(t *testing.T) {
	for _, r := range literalRefs {
		for _, x := range r.examples {
			literalProbe(t, []byte(x), r.shape, true)
			literalProbe(t, []byte(" \t"+x+"\r\n"), r.shape, true)
			for _, p := range []string{x + ";", "s " + x, x + " " + x, x + "\x00", x + "\nmore", x + "()", x + " &", x + "\u202e", x + "\uff1b", x + "\xf0\x90", strings.Replace(x, "} / {", "}} / {{", 1)} {
				if p != x {
					literalProbe(t, []byte(p), r.shape, false)
				}
			}
		}
	}
	for _, s := range []string{
		`<script>export let name = getName();</script>`,
		`<script>export let name = ctx.name;</script>`,
		`<script>export let name = 'a\x20b';</script>`,
		`<script>export const name;</script>`,
		`<script>export let n; dispatch();</script>`,
		`<script>export let n;`,
		`<script src="app.js">export let n;</script>`,
		`<script>let n;</script>`,
		`<script>export let a; /* next */</script>`,
	} {
		literalProbe(t, []byte(s), secvec.ShapeExportedProperties, false)
	}
}

func TestQuantityPrefixLengthAndCase(t *testing.T) {
	for _, name := range []string{"a", "Z", "A0_b", "b" + strings.Repeat("3", 62)} {
		literalProbe(t, []byte(" \t{"+name+"} / {Left_2} 条\r\n"), secvec.ShapeQuantityLabel, true)
	}
	for _, name := range []string{"", "1", "_A", " a", "雪", strings.Repeat("z", 64)} {
		literalProbe(t, []byte("{"+name+"} / {max} files"), secvec.ShapeQuantityLabel, false)
	}
	for _, raw := range []string{"{", "{Z", "{}", "{a} / {b}", `{"id":42}`, strings.Repeat(" ", 255) + "{a} / {b} x"} {
		literalProbe(t, []byte(raw), secvec.ShapeQuantityLabel, false)
	}
}

func TestLiteralAndHeaderTrackIsolation(t *testing.T) {
	for _, inputCase := range actionInputs(t) {
		for _, tc := range []struct {
			input        string
			flag         string
			raw, decoded bool
		}{
			{"{count} / {total} files", "quantity_label", true, false},
			{"%7Bcount%7D%20%2F%20%7Btotal%7D%20files", "quantity_label", false, false},
			{"  \"time\":\"2025-01-02T03:04:05Z\"", "clock_member", true, false},
			{"%22time%22:%222025-01-02T03:04:05Z%22", "clock_member", false, false},
			{"x\r\nLocation: /", "crlf_synth_header", false, false},
			{"x%0D%0ALocation%3A /", "crlf_synth_header", false, true},
			{"x%0D%0AX-Test%3A abc", "crlf_synth_header", false, true},
			{"x\r\nX-Test: abc", "crlf_synth_header", false, false},
		} {
			b := []byte(tc.input)
			inputCase.read(t, b, func(a ragel.FlowActions) {
				raw, decoded := namedFlag(t, a, ragel.TrackRaw, tc.flag), namedFlag(t, a, ragel.TrackDecoded, tc.flag)
				if raw != tc.raw || decoded != tc.decoded || namedFlag(t, a, ragel.TrackBase64, tc.flag) {
					t.Errorf("%q: got raw=%v decoded=%v, want raw=%v decoded=%v", tc.input, raw, decoded, tc.raw, tc.decoded)
				}
			})
		}
	}
}

package secvec

import (
	"bytes"
	"regexp"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

var literalRefs = []struct {
	name     string
	shape    ContentShape
	re       *regexp.Regexp
	examples []string
}{
	{"time", ShapeTimestampMember, regexp.MustCompile(`^"[a-zA-Z][a-zA-Z_0-9]{0,62}":[ \t]*"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(Z|[+-]\d{2}:\d{2})",?$`), []string{
		`"created": "2026-05-20T03:28:19+08:00",`, `"Time3":"2026-05-20T03:28:19Z"`, `"issued_at":"2026-05-20T03:28:19-04:30"`}},
	{"quantity", ShapeQuantityLabel, regexp.MustCompile(`^\{[a-zA-Z][a-zA-Z_0-9]{0,62}\} / \{[a-zA-Z][a-zA-Z_0-9]{0,62}\} \pL+$`), []string{
		"{count} / {total} files", "{now} / {max} 条", "{x} / {lim_2} 秒"}},
	{"component", ShapeExportedProperties, regexp.MustCompile(`^<script>[ \t\r\n]*(export[ \t]+(let[ \t]+[a-zA-Z_]\w*[ \t\r\n]*|(?:let|const)[ \t]+[a-zA-Z_]\w*[ \t\r\n]*=[ \t\r\n]*(true|false|null|\d+|"[\w -]*"|'[\w -]*'|\[\]|\{\})[ \t\r\n]*);[ \t\r\n]*)+</script>$`), []string{
		`<script>export let caption;</script>`,
		`<script>export const size = 25; export let open = false;</script>`,
		"<script>\nexport let firstName = 'Blue team';\n export const data_2=[];\n</script>"}},
}

func literalProbe(t testing.TB, b []byte, match ContentShape, want bool) {
	t.Helper()
	e := getRulesEngine()
	for _, p := range []*ragel.Program{e.prog, e.prog.PureGoView()} {
		sc, err := p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		if _, err := p.ScanStream(b, 0, summaryStreamOptions(e, len(b)), sc); err != nil {
			t.Fatal(err)
		}
		profile := describeContent(e, sc, summaryDecodeBytes, ContentCompact)
		expected := ContentShape(0)
		if want {
			expected = match
		}
		if got := profile.Shape & (ShapeTimestampMember | ShapeQuantityLabel | ShapeExportedProperties); got != expected {
			t.Fatalf("bad shape %v for %q (%v)", profile.Shape, b, sc.Stats.HasDecoded)
		}
		label, unrelated := ClassCMDi, ClassXSS
		if match == ShapeExportedProperties {
			label, unrelated = unrelated, label
		}
		if got := payloadLiteral(e, sc, payloadCues{}, label); got != want {
			t.Fatalf("bad interpretation %v for %q (dec=%v chains=%x)", got, b, sc.Stats.HasDecoded, sc.TrackActiveChainMask(ragel.TrackRaw))
		}
		if payloadLiteral(e, sc, payloadCues{active: 1}, label) || payloadLiteral(e, sc, payloadCues{}, unrelated) {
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
		literalProbe(t, []byte(s), ShapeExportedProperties, false)
	}
}

func TestQuantityPrefixLengthAndCase(t *testing.T) {
	for _, name := range []string{"a", "Z", "A0_b", "b" + strings.Repeat("3", 62)} {
		literalProbe(t, []byte(" \t{"+name+"} / {Left_2} 条\r\n"), ShapeQuantityLabel, true)
	}
	for _, name := range []string{"", "1", "_A", " a", "雪", strings.Repeat("z", 64)} {
		literalProbe(t, []byte("{"+name+"} / {max} files"), ShapeQuantityLabel, false)
	}
	for _, raw := range []string{"{", "{Z", "{}", "{a} / {b}", `{"id":42}`, strings.Repeat(" ", 255) + "{a} / {b} x"} {
		literalProbe(t, []byte(raw), ShapeQuantityLabel, false)
	}
}

func FuzzStaticContent(f *testing.F) {
	for _, r := range literalRefs {
		for _, x := range r.examples {
			f.Add([]byte(x))
		}
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) == 0 || len(b) > 512 {
			return
		}
		s := newPayloadStream(b)
		defer s.close()
		if !s.next() || len(s.bytes) != len(b) {
			return
		}
		sc := s.ws.sc
		a := describeContent(s.engine, sc, summaryDecodeBytes, ContentCompact)
		trim := bytes.Trim(b, " \t\n\v\f\r")
		var match ContentShape
		for _, r := range literalRefs {
			has := a.Shape&r.shape != 0
			expected := r.re.Match(trim)
			if has && !expected || !has && expected && len(b) <= 256 && sc.Stats.ValidUTF8 {
				t.Fatalf("mismatch for %s proof, got %v want %v", r.name, has, expected)
			}
			if has {
				match |= r.shape
			}
		}
		if payloadLiteral(s.engine, sc, s.pre, ClassCMDi) && match&(ShapeTimestampMember|ShapeQuantityLabel) == 0 ||
			payloadLiteral(s.engine, sc, s.pre, ClassXSS) && match&ShapeExportedProperties == 0 {
			t.Fatal("accepted unrecognized input")
		}
	})
}

func TestLiteralAndHeaderTrackIsolation(t *testing.T) {
	e := getRulesEngine()
	for _, prog := range []*ragel.Program{e.prog, e.prog.PureGoView()} {
		sc, err := prog.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		for _, tc := range []struct {
			input        string
			flag         ragel.FlagID
			raw, decoded bool
		}{
			{"{count} / {total} files", e.flags.quantityLabel, true, false},
			{"%7Bcount%7D%20%2F%20%7Btotal%7D%20files", e.flags.quantityLabel, false, false},
			{"  \"time\":\"2025-01-02T03:04:05Z\"", e.flags.clockMember, true, false},
			{"%22time%22:%222025-01-02T03:04:05Z%22", e.flags.clockMember, false, false},
			{"x\r\nLocation: /", e.flags.crlfSynthHeader, false, false},
			{"x%0D%0ALocation%3A /", e.flags.crlfSynthHeader, false, true},
			{"x%0D%0AX-Test%3A abc", e.flags.crlfSynthHeader, false, true},
			{"x\r\nX-Test: abc", e.flags.crlfSynthHeader, false, false},
		} {
			b := []byte(tc.input)
			if _, err := prog.ScanStream(b, 0, summaryStreamOptions(e, len(b)), sc); err != nil {
				t.Fatal(err)
			}
			raw, decoded := sc.TrackHasFlag(ragel.TrackRaw, tc.flag), sc.TrackHasFlag(ragel.TrackDecoded, tc.flag)
			if raw != tc.raw || decoded != tc.decoded || sc.TrackHasFlag(ragel.TrackBase64, tc.flag) {
				t.Errorf("%q: got raw=%v decoded=%v, want raw=%v decoded=%v", tc.input, raw, decoded, tc.raw, tc.decoded)
			}
		}
	}
}

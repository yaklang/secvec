//go:build minirehs_regions

package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/plans/cookie"
	"github.com/yaklang/secvec/projector"
	"github.com/yaklang/secvec/vecplan"
)

func TestNegotiationFieldRole(t *testing.T) {
	for _, c := range []struct {
		text        string
		media, lang bool
	}{
		{"application/json", true, false},
		{"text/html, application/xhtml+xml;q=0.95, */*;q=0.1", true, false},
		{"en-US, zh-CN;q=0.65, *;q=0", false, true},
		{"zh-Hant-TW", false, true},
		{"English", false, true},
		{"text/*;q=1.01", false, false},
		{"text/", false, false},
		{"image/*;", false, false},
		{"en-US,", false, false},
		{"application/json\n", false, false},
		{"\xfftext/html", false, false},
		{"", false, false},
	} {
		raw := []byte(c.text)
		v := plans.ReadNegotiation(raw)
		if v.Matches("accept") != c.media || v.Matches("accept-language") != c.lang || v.Matches("cookie") {
			t.Errorf("unexpected negotiation role for %q", c.text)
		}
		if v.Measured && v.Mask != referencePresence(raw) {
			t.Errorf("mask mismatch for %q", c.text)
		}
	}
}

func TestCookieWireForms(t *testing.T) {
	for _, c := range []struct {
		text  string
		valid bool
	}{
		{"GA1.1.123456.1700000000", true},
		{"GS2.2..123456", false},
		{"fb.12.345678", true},
		{`"abc_3=FF01-2"`, true},
		{`"abc_3=FF01-Z"`, false},
		{"ffff-01|abcd|111", true},
		{"ffff-01||abcd", false},
		{strings.Repeat("0", 41) + "|ab", false},
		{strings.Repeat("A", 18) + "%3fKEY%3D" + strings.Repeat("0", 16), true},
		{strings.Repeat("A", 18) + "?key=" + strings.Repeat("f", 65), false},
		{" " + strings.Repeat("A", 18) + "?key=" + strings.Repeat("0", 16), false},
		{strings.Repeat("a", 20) + "\x00ABC\ng", false},
	} {
		raw := []byte(c.text)
		v := cookieplan.ReadSpelling(raw)
		if !v.Measured || secvec.ProjectCookieValue(v).Identifier != c.valid {
			t.Errorf("wrong shape for %q", c.text)
		}
		if vecplan.FoldedMask(v.Mask) != referencePresence(raw) {
			t.Errorf("mask mismatch for %q", c.text)
		}
		clear(raw)
		if secvec.ProjectCookieValue(v).Identifier != c.valid {
			t.Fatal("inconsistent cached facts")
		}
	}
}

func TestCookieTokenTracks(t *testing.T) {
	id := strings.Repeat("a", 16)
	for _, tc := range []struct {
		value          string
		opaque, sensor bool
	}{
		{id, true, true},
		{id + "=~part==", true, true},
		{id + "=a", false, false},
		{id + "===~", false, false},
		{id + "~part==|" + id, false, true},
		{id + "~part===|" + id, false, false},
		{strings.Repeat("a", 15) + "~part==|" + id, false, false},
		{strings.Repeat("A", 65) + "~part==|" + id, false, false},
		{"P" + id, false, false},
		{id + ".", false, false},
	} {
		raw := []byte(tc.value)
		wire := cookieplan.ReadSpelling(raw)
		if claim := secvec.ProjectCookieValue(wire); claim.Token != tc.opaque || claim.SensorToken != tc.sensor {
			t.Fatalf("wrong token flags for %q", tc.value)
		}
		view := []byte(id + "=x")
		decoded := cookieplan.ReadSpelling(view)
		if secvec.ProjectCookieValue(decoded).SensorToken || secvec.ProjectCookieValue(wire).SensorToken != tc.sensor {
			t.Fatalf("decoded form changed wire evidence for %q", tc.value)
		}
	}
}

func TestBrowserWireRoleAndVeto(t *testing.T) {
	for _, c := range []struct {
		text              string
		hint, short, want bool
	}{
		{"Mozilla/5.0 (Tablet; OS:4.2) Product/1.0 (EN)", false, false, true},
		{"Mozilla/5.0 (Tablet; OS:4.2) (x (y))", false, false, false},
		{"Mozilla/5.0 (Test) Product; Ver 2", false, false, false},
		{"Mozilla/5.0 (Test;, Detail) Product/1.0", false, false, false},
		{"Mozilla/5.0 (InCOMPATIBLE) Product/1.0", false, false, false},
		{"Mozilla/5.0 (Tablet; OS) Product/1.0\xff", false, false, false},
		{`"Example";v="2", "Other/Client";v="3"`, true, false, true},
		{`"One/2","Two/3"`, true, false, false},
		{`"One"2"`, true, false, false},
		{`"One.."`, true, false, false},
		{"?1", true, true, true}, {"?1", true, false, false},
	} {
		raw := []byte(c.text)
		measured := plans.ReadBrowserValue(raw, c.hint)
		if measured.Width != len(raw) || measured.Mask != referencePresence(raw) || measured.Accepted(c.short) != c.want || plans.ReadBrowserValue(raw, c.hint).Accepted(c.short) != c.want {
			t.Errorf("wire facts mismatch for %q", c.text)
		}
	}
}

func TestCookieLabelGrammar(t *testing.T) {
	for _, c := range []struct {
		text string
		want bool
	}{
		{"gabc$z", true}, {"_012$1$g", true}, {"$g1234", false}, {"abcde$", false},
		{"aaa$$a", false}, {"_012$Z", false}, {"abc.$b", false}, {"ab$z|c", false},
		{strings.Repeat("f", 95) + "$2", false},
	} {
		raw := []byte(c.text)
		f := secvec.ProjectCookieValue(cookieplan.ReadSpelling(raw))
		if f.DollarLabel(true) != c.want {
			t.Errorf("%q", c.text)
		}
		if f.DollarLabel(false) {
			t.Fatal("value role borrowed by pair")
		}
	}
}

func TestLabelOwnersAndDelimiters(t *testing.T) {
	var v vecplan.LabelViews
	for _, tc := range []struct {
		text                        string
		decoded, interior, word, ok bool
	}{
		{"abc$z;D", false, false, true, true},
		{"name (Local Time);1", true, false, true, false},
		{"a;B$_poST_v2", false, true, false, true},
		{"abc (UTC)", true, true, true, true},
	} {
		for pass := 0; pass < 2; pass++ {
			s := v.Observe([]byte(tc.text), tc.decoded, tc.interior)
			if s.Dollar() != tc.word || (s&vecplan.LabelParentheses != 0 && s&vecplan.LabelBadSeparator == 0) != tc.ok {
				t.Fatalf("label %q pass %d bits %x", tc.text, pass, s)
			}
		}
	}
	v.Reset()
	if v.Observe([]byte("Z$"), false, false).Dollar() {
		t.Fatal("previous field retained")
	}
	for _, s := range []string{"$_Get", "A$ifS", "$_server", "a$$", "$@abc", "$é"} {
		if (*vecplan.LabelViews)(nil).Observe([]byte(s), false, false).Dollar() {
			t.Errorf("unexpected suffix in %q", s)
		}
	}
	for _, s := range []string{"é$a", "$_alpha", "$A9$2", "A$0"} {
		if !(*vecplan.LabelViews)(nil).Observe([]byte(s), false, false).Dollar() {
			t.Errorf("missing suffix in %q", s)
		}
	}
}

func TestClientHintListFieldAndChunkBoundaries(t *testing.T) {
	for _, tc := range []struct {
		value string
		ok    bool
	}{
		{"ABC;12", true}, {"ab;1", false}, {"ab;1|de;2", true},
		{"abc.123: beta;2.0|XYZ;11", true}, {"ABC.;1", true},
		{"a;1234", false}, {"_ABC;1", false}, {"AB ;123", false},
		{"ABC;12|", false}, {"ABC;1..2", false}, {"ABC;1.", false},
		{"A--B;2", false}, {"A..B;2", false}, {"aConstructor;2", false},
		{strings.Repeat("C", 48) + ";" + strings.Repeat("1", 32), true},
		{strings.Repeat("C", 49) + ";12", false}, {"ABC;" + strings.Repeat("3", 33), false},
		{"Cloud;1|trail;2|abc;4", true}, {"Cloud;1||trail;2", false},
	} {
		b := []byte(tc.value)

		if got := plans.BrandList(b); got != tc.ok {
			t.Fatalf("list %q accepted=%v", tc.value, got)
		}
		for i := 0; i <= len(b); i++ {
			r := plans.ClientBrands().Start(nil)
			r.Feed(b[:i], false, nil)
			ok := r.Feed(b[i:], true, nil) == 0 && len(b) >= 6 && r.Forms == 1 && r.Classes&(vecplan.TextRepeated|vecplan.TextPrototype) == 0
			if ok != tc.ok {
				t.Fatalf("list %q split %d accepted=%v", tc.value, i, ok)
			}
		}
	}
}

// A final dot in natural text is evaluated after the whole field's
// separators are known. Supplying a mask early must not change this.
func TestHTTPWordFieldCompletion(t *testing.T) {
	for _, c := range []struct {
		text    string
		allowed bool
	}{
		{"simple flower.", true},
		{"simpleflower.", false},
		{"simple  flower..", false},
		{"simple flower", true},
	} {
		raw := []byte(c.text)
		var words projector.WordSummary
		words = committedWords(raw, fieldplan.HTTPWords())
		ok := words.Accepted && words.Pairs&fieldplan.PairRepeated == 0 && !(raw[len(raw)-1] == '.' && words.Mask[0]&(1<<' ') == 0)
		if ok != c.allowed {
			t.Errorf("caption %q word projection got %v, want %v", c.text, ok, c.allowed)
		}
	}
}

func TestCookieRoleWindowIdentity(t *testing.T) {
	for _, start := range []string{"P", "PD", "BaH", "BAh", "_wE", "UEs", "TVq", "Tzo", "f0V", "YTo", "Czo", "YTO", "Ro0a", "ac:ed", "ac ed", "ac-ed", "eyJ", "-", "/", "g", "G", "y", "r", "p", "%7B%22"} {
		for _, length := range []int{16, 257, 258, 262, 263, 2048, 2049} {
			b := []byte(start + strings.Repeat("z", length-len(start)))
			if len(b) > 257 {
				b[257] = 'u'
			}
			raw := append([]byte("k="), b...)
			cur := cookieplan.ScreenFields().Read(raw)
			var e ragel.ListEvent
			if !cur.Next(&e, nil, false) {
				t.Fatal("missing value")
			}
			if length > 2048 {
				if e.Value.FormsKnown {
					t.Fatal("partial classification")
				}
				continue
			}
			classes, _ := cookieplan.ScreenFields().ProjectSpelling(b)
			if !e.Value.FormsKnown || e.Value.Forms != classes {
				t.Fatalf("scope %d", length)
			}
			expected := referenceSerializationPrefix(b) || referenceTransferPrefix(b)
			flags := uint16(classes)
			if (flags&cookieplan.FormTransferPrefix != 0) != expected || (flags&cookieplan.FormExcludedPosition != 0) != (length > 257) ||
				(flags&cookieplan.FormObjectHead != 0) != (b[0] == '%') {
				t.Fatalf("window mismatch %s %d %x", start, length, flags)
			}
			veto := b[0] == '/' || b[0] == '-' || b[0] == 'P' || b[0]|32 == 'g' || b[0]|32 == 'y' || b[0]|32 == 'r'
			if (flags&cookieplan.FormExcludedHead != 0) != veto {
				t.Fatalf("prefix mismatch %s", start)
			}
		}
	}
}

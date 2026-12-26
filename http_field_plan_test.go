//go:build minirehs_regions

package secvec

import (
	"strings"
	"testing"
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
		var m httpFieldMeta
		var rm [4]uint64
		var have bool
		if m.acceptsNegotiation("accept", raw, &rm, &have) != c.media ||
			m.acceptsNegotiation("accept-language", raw, &rm, nil) != c.lang ||
			m.acceptsNegotiation("cookie", raw, &rm, nil) {
			t.Errorf("unexpected negotiation role for %q", c.text)
		}
		if have && rm != computeBytePresenceMask(raw) {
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
		var m httpFieldMeta
		var rm [4]uint64
		var have bool
		if m.acceptsCookieForm(raw, &rm, &have) != c.valid {
			t.Errorf("wrong shape for %q", c.text)
		}
		if have && rm != computeBytePresenceMask(raw) {
			t.Errorf("mask mismatch for %q", c.text)
		}
		if m.acceptsCookieForm(raw, &rm, nil) != c.valid {
			t.Fatal("inconsistent cached facts")
		}
	}
}

// A final dot in natural text is evaluated after the whole field's
// separators are known. Supplying a mask early must not change this.
func TestHTTPWordFieldCompletion(t *testing.T) {
	w := new(HTTPRegionWorkspace)
	w.engine = getRulesEngine()
	w.views.fields = make([]httpFieldMeta, 1)
	w.views.groups = make(map[httpGroup]httpGroupStats)
	f := httpParamRef{loc: LocQuery, name: "caption"}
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
		for _, early := range []bool{true, false} {
			var mask [4]uint64
			if early {
				mask = computeBytePresenceMask(raw)
			}
			if ok := w.tryVerifyPreC99PureASCIIZeroSignal(0, raw, f, &mask, early); ok != c.allowed {
				t.Errorf("caption %q, mask ready %v, accepted %v", c.text, early, ok)
			}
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
		rm := computeBytePresenceMask(raw)
		var m httpFieldMeta
		if m.cookieToken(raw, &rm, false, false) != tc.opaque || m.cookieToken(raw, &rm, false, true) != tc.sensor {
			t.Fatalf("wrong token flags for %q", tc.value)
		}
		view := []byte(id + "=x")
		vm := computeBytePresenceMask(view)
		if m.cookieToken(view, &vm, true, true) || m.cookieToken(raw, &rm, false, true) != tc.sensor {
			t.Fatalf("decoded form changed wire evidence for %q", tc.value)
		}
	}
}

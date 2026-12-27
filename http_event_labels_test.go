//go:build minirehs_regions

package secvec

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

const eventSettings = `{"widgets":["books","分类"],"mode":"onclick=blue","label":"colors"}`

func eventSettingsWire(loc ParamLocation, name, encoded, extra string) []byte {
	field := name + "=" + encoded + extra
	switch loc {
	case LocCookie:
		return []byte("GET /dashboard HTTP/1.1\r\nHost: example.test\r\nCookie: " + field + "\r\n\r\n")
	case LocBody:
		return []byte(fmt.Sprintf("POST /dashboard HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s", len(field), field))
	default:
		return []byte("GET /dashboard?" + field + " HTTP/1.1\r\nHost: example.test\r\n\r\n")
	}
}

func TestScreenEventLabels(t *testing.T) {
	f, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, opt := range []HTTPStructureOptions{
		{}, {Mode: HTTPStructureAdaptive}, {Mode: HTTPStructureAll},
		{Mode: HTTPStructureAll, Track: ragel.SyntaxOptions{Languages: ragel.SyntaxJSON, MaxFieldEdits: 1}},
		{Mode: HTTPStructureAll, Track: ragel.SyntaxOptions{Languages: ragel.SyntaxSQL, MaxTokens: 2}},
		{},
	} {
		if err := w.SetStructureOptions(opt); err != nil {
			t.Fatal(err)
		}
		for _, loc := range []ParamLocation{LocQuery, LocCookie, LocBody} {
			raw := eventSettingsWire(loc, "settings", labelWire(eventSettings), "")
			legacy, err := f.FilterInto(raw, cfg, nil, w)
			if err != nil || !legacy.Alert || legacy.Resolution != 0 {
				t.Fatalf("%s: legacy decision changed: %v", loc, err)
			}
			r, err := d.DetectInto(raw, cfg, nil, w)
			if err != nil || !r.BaseAlert || r.Alert || r.Review || r.Incomplete || r.Resolution != HTTPResolvedMetadata ||
				r.ScoredValues != 1 || r.ValueTrees == 0 || r.Attribution != (HTTPAttribution{}) || r.Outcome != HTTPReviewNotNeeded {
				t.Fatalf("%s mode %d: base=%t alert=%t review=%t resolution=%d trees=%d err=%v", loc, opt.Mode, r.BaseAlert, r.Alert, r.Review, r.Resolution, r.ValueTrees, err)
			}
			// Reuse the same slot with a call instead of a plain label.
			active := strings.Replace(eventSettings, "=blue", "=paint()", 1)
			r, err = d.DetectInto(eventSettingsWire(loc, "settings", labelWire(active), ""), cfg, nil, w)
			if err != nil || !r.Alert || r.Resolution != 0 || r.Review {
				t.Fatalf("%s mode %d: call lost: %v", loc, opt.Mode, err)
			}
		}
	}
}

func TestEventLabelCapture(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	_, cfg, w := screenWorker(t)
	w.SetFramingOptions(HTTPFramingOptions{WireMessage: true})
	raw := eventSettingsWire(LocQuery, "settings", labelWire(eventSettings), "")
	for _, tc := range []struct {
		input HTTPInputState
		want  HTTPAction
	}{
		{HTTPInputComplete, HTTPAllow},
		{HTTPInputUnknown, HTTPObserve},
		{HTTPInputPartial, HTTPReview},
	} {
		r, advice, err := d.ShadowInto(raw, cfg, nil, w, HTTPShadowOptions{Input: tc.input})
		if err != nil || !r.BaseAlert || r.Alert || r.Resolution != HTTPResolvedMetadata || advice.Action != tc.want ||
			(tc.input != HTTPInputComplete) != (advice.Reasons&HTTPUnverifiedInput != 0) {
			t.Errorf("input %d: action=%s reasons=%#x resolution=%d err=%v", tc.input, advice.Action, advice.Reasons, r.Resolution, err)
		}
	}
}

func TestEventLabelIsolation(t *testing.T) {
	f, cfg, w := screenWorker(t)
	x := labelWire(eventSettings)
	for _, tc := range []struct{ name, encoded, extra string }{
		{"settings", x, "&Settings=two"}, {"settings", x, "&%73ettings=two"},
		{"settings", x, "&next=" + x}, {"settings", x, "&note=%00"},
		{"settings", labelWire(x), ""}, {"settings", x + "%20", ""}, {"settings", x + "%", ""},
		{"session", x, ""}, {"token", x, ""}, {"password", x, ""}, {"next", x, ""}, {"url", x, ""},
	} {
		r, err := f.ScreenInto(eventSettingsWire(LocQuery, tc.name, tc.encoded, tc.extra), cfg, nil, w)
		if err != nil || r.Resolution != 0 || tc.extra == "&note=%00" && !r.Alert {
			t.Errorf("unrelated or ambiguous field %q %q: %d %v", tc.name, tc.extra, r.Resolution, err)
		}
	}
	for _, replace := range [][2]string{
		{"=blue", "=blue.now"}, {"=blue", "=blue()"}, {"=blue", "=blue+red"}, {"=blue", "=blue;"},
		{"=blue", "=blue "}, {"=blue", "=blue\\u0021"}, {"=blue", "=蓝色"}, {"=blue", "=blue=red"},
		{"=blue", "=blue,red"}, {"=blue", "=00000000000"}, {"=blue", "="}, {"=blue", "=blue#"},
		{"books", "onload=red"}, {"books", "<b>red</b>"}, {"label", "MODE"}, {"label", "unboundedkey"},
		{"colors", "http://example.test"}, {"colors", "abc.xyz"}, {"colors", "a b"}, {"colors", "a+b"},
	} {
		body := strings.Replace(eventSettings, replace[0], replace[1], 1)
		r, err := f.ScreenInto(eventSettingsWire(LocQuery, "settings", labelWire(body), ""), cfg, nil, w)
		if err != nil || r.Resolution != 0 {
			t.Errorf("accepted %q: %v", body, err)
		}
	}
	cfg.Limits.MaxBytes = 16
	r, err := f.ScreenInto(eventSettingsWire(LocQuery, "settings", x, ""), cfg, nil, w)
	if err != nil || !r.Incomplete || r.Resolution != 0 || (!r.Alert && !r.Review) {
		t.Fatal("incomplete record", err)
	}
}

func TestEncodedObjectBoundary(t *testing.T) {
	for _, tc := range []struct {
		wire string
		want bool
	}{
		{"", false}, {"%7B%22x%22", false},
		{"%22ontransitionend%3Dblue%22", true},
		{`"ONCHANGE=blue"`, true}, {"%22OnClick%3dblue%22", true},
		{"%22donor%3Dblue%22", false}, {"%22output%3Dblue%22", false},
		{"%22onclick%3Dpaint%28%29%22", false}, {"%22onclick=paint()", false},
		{"%22onclick=bl+ue", false}, {"%22onclick%3", false},
		{"%22on=blue%2B", true}, {"%22on=blue%2+", false},
		{"%22on=blue%2%28", false}, {"%22on=blue%2", true},
		{"%2%22onClick%3d1", true}, {"%2522onClick=1", false},
		{"%22onA%22ONB=1", true}, {"%22onA2=1", false},
		{"%28%22onB=+1", false}, {"%22onB=1%29", true},
		{strings.Repeat("a", fieldplan.MaxArgumentBytes-6) + "%22on=", true},
		{strings.Repeat("a", fieldplan.MaxArgumentBytes-5) + "%22on=", false},
		{strings.Repeat("a", fieldplan.MaxArgumentBytes) + "%2+", false},
		{"%22onclick=blue" + strings.Repeat("x", fieldplan.MaxArgumentBytes), false},
	} {
		for _, sep := range []string{"&", ";"} {
			wire := tc.wire + sep + "next=%22onclick=blue+"
			n, plus, hint := encodedObjectEnd([]byte(wire), sep[0])
			if n != len(tc.wire) || plus != strings.Contains(tc.wire, "+") || hint != tc.want {
				t.Errorf("len=%d sep=%s: end=%d plus=%t hint=%t want=%t", len(tc.wire), sep, n, plus, hint, tc.want)
			}
		}
	}
}

func TestEncodedObjectSpanEdges(t *testing.T) {
	// Move the first significant pair through the scalar prefix, every
	// vector lane, and the tail. The next value must never veto this one.
	for _, sep := range []byte{'&', ';'} {
		for offset := 6; offset <= 135; offset++ {
			pad := strings.Repeat("a", offset-6)
			for _, tc := range []struct {
				first, last string
				want        bool
			}{
				{"%7b%22", "%22ONchange%3Dblue", true},
				{"%7B%22", `"onB=1`, true},
				{"%7B%22", "%2%22onB=1", true},
				{"%7B%22", "%2522onB=1", false},
				{"%7B%22", "%28%22onB=1", false},
				{"%7B%22onB=1", "%28", false},
				{"%7B%22onB=1", "(", false},
				{"%7B%22onB=1", "+", false},
				{"%7B%22onB=1", "28%29", true},
				{"%7B%22onB=1", "", true},
			} {
				value := tc.first + pad + tc.last
				for _, tail := range []string{"", string(sep) + "\xff+%28%22onB=1" + pad} {
					end, plus, hint := encodedObjectEnd([]byte(value+tail), sep)
					if end != len(value) || plus != strings.Contains(value, "+") || hint != tc.want {
						t.Fatalf("sep=%c value=%q tail=%q: end=%d plus=%v hint=%v", sep, value, tail, end, plus, hint)
					}
				}
			}
		}
	}
}

func FuzzEncodedObjectBoundary(f *testing.F) {
	for _, text := range []string{"", "x%3&d=on", "%22on%3D1;x=+", labelWire(eventSettings), "a+;b&c", "%22onchange=blue%28", "%22onload=o&+;"} {
		f.Add(text)
	}
	f.Fuzz(func(t *testing.T, text string) {
		for _, sep := range []string{"&", ";"} {
			first, _, _ := strings.Cut(text, sep)
			n, plus, hint := encodedObjectEnd([]byte(text), sep[0])
			_, _, isolated := encodedObjectEnd([]byte(first), sep[0])
			if n != len(first) || plus != strings.Contains(first, "+") || hint != isolated || hint && (plus || len(first) > fieldplan.MaxArgumentBytes) {
				t.Fatalf("field boundary or candidate leaked across %s", sep)
			}
		}
	})
}

func FuzzEventLabelRecord(f *testing.F) {
	for _, s := range []string{eventSettings, `{"key":"onload=1","a":"b"}`, `{"k":"onload=1","K":"b"}`, `{"a":["b","c"],"k":"onload=paint()"}`} {
		f.Add(s, uint16(len(s)/2))
	}
	s, err := ragel.NewSyntaxState(ragel.SyntaxOptions{Languages: ragel.SyntaxJSON}, nil)
	if err != nil {
		f.Fatal(err)
	}
	s.SetTokenReducer(reduceLabels)
	assignment := regexp.MustCompile(`^[a-zA-Z0-9_]+=(?:[a-zA-Z]{1,10}|[0-9]{1,10})$`)
	f.Fuzz(func(t *testing.T, text string, n uint16) {
		if len(text) > fieldplan.MaxArgumentBytes || !utf8.ValidString(text) {
			return
		}
		s.Reset()
		i := int(n) % (len(text) + 1)
		s.Push([]byte(text[:i]))
		s.Push([]byte(text[i:]))
		v := s.Finish()
		r := s.Reduction()
		if r[labelPhase] != eventDone || r[eventMatch] == 0 || r[labelEnd] != v.Bytes || r[labelCount] < 2 || v.JSON.Status != ragel.SyntaxComplete {
			return
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(text), &obj); err != nil || len(obj) != int(r[labelCount]) {
			t.Fatal("invalid JSON or duplicate key")
		}
		lo, hi := int(r[eventMatch]>>32), int(uint32(r[eventMatch]))
		if lo < 1 || lo >= hi || hi >= len(text) || text[lo-1] != '"' || text[hi-1] != '=' || strings.Count(text, "=") != 1 {
			t.Fatal("ambiguous match bounds")
		}
		key := text[lo:hi]
		for _, val := range obj {
			if item, ok := val.(string); ok && strings.HasPrefix(item, key) && assignment.MatchString(item) {
				return
			}
		}
		t.Fatal("assignment not bound to a scalar")
	})
}

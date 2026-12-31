package secvec

import (
	"net/url"
	"strconv"
	"strings"
	"testing"
)

func TestBrowserCallbackBoundary(t *testing.T) {
	// These are inert fragments. An ordinary resource, a display of a
	// call, and two separate fields must all be insufficient.
	const head = "<a href=\"//\r\n);//\"><span>"
	const call = "confirm(document.domain)"
	const tail = "f(k){" + call + ";};//</span>"
	field := func(s string) string { return `{"body":` + strconv.Quote(s) + `,"ok":false}` }
	uri := func(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }
	for _, tc := range []struct {
		in             string
		match, decoded bool
	}{
		{field(head + tail), true, false},
		{head + tail, true, false},
		{field(strings.Replace(head, "\r\n", "\n", 1) + tail), true, false},
		{strings.Replace(head, "\r\n", "\n", 1) + tail, true, false},
		{uri(head + tail), true, true},
		{uri(strings.Replace(head+tail, "confirm", "prompt", 1)), true, true},
		{field(strings.Replace(head+tail, "domain", "cookie", 1)), true, false},
		{field(strings.Replace(head+tail, "domain", "title", 1)), false, false},
		{field(strings.Replace(head+tail, "\r\n", "", 1)), false, false},
		{uri(strings.Replace(head+tail, "\r\n", " ", 1)), false, false},
		{field(strings.Replace(head+tail, ");", "about", 1)), false, false},
		{field(strings.Replace(head+tail, ";//</", ";</", 1)), false, false},
		{field(head + call), false, false},
		{field(head + "annotation: " + call + ";};//</span>"), false, false},
		{field("<span>" + tail), false, false},
		{field(`<a href="//site.test"><span>` + tail), false, false},
		{`{"caption":` + strconv.Quote(head) + `,"body":` + strconv.Quote(tail) + `}`, false, false},
		{uri(head) + "&content=" + uri(tail), false, false},
		{field(head + "```" + tail + "```"), false, false},
	} {
		contractBehavior(t, []byte(tc.in), func(s *contractInterval) {
			d := s.candidate(PayloadDetection{})
			ok := d.Source == PayloadFromBehavior
			e := d.Evidence
			if ok != tc.match || ok && (!d.Alert || d.Review || d.Family != ClassXSS || !e.Localized || e.Decoded != tc.decoded ||
				e.ByteStart < 0 || e.ByteEnd > len(tc.in) || e.ByteStart >= e.ByteEnd || !strings.Contains(tc.in[e.ByteStart:e.ByteEnd], "document.")) {
				t.Errorf("callback=%v evidence=%v for %q", ok, e, tc.in)
			}
			if s.candidate(PayloadDetection{Prediction: Prediction{AllowlistVetoed: true}}).Alert || s.candidate(PayloadDetection{Alert: true}).Alert {
				t.Fatal("overrode prior decision")
			}

		})
	}
}

func FuzzBrowserCallback(f *testing.F) {
	for _, value := range []string{
		"<span>source text</span>",
		"<a href=\"//\n);//\"><em>f(x){confirm(document.domain);};//</em>",
		"f(k){prompt(document.title);};//</i>",
	} {
		f.Add(value)
	}
	f.Fuzz(func(t *testing.T, value string) {
		if len(value) > 400 {
			return
		}
		raw := []byte(`{"item":` + strconv.Quote(value) + `}`)
		contractBehavior(t, raw, func(s *contractInterval) {
			d := s.candidate(PayloadDetection{})
			if d.Source == PayloadFromBehavior {
				e := d.Evidence
				if !d.Alert || d.Review || d.Family != ClassXSS || !e.Localized || e.ByteStart < 0 || e.ByteEnd > len(raw) || e.ByteStart >= e.ByteEnd ||
					!strings.Contains(strings.ToLower(string(raw[e.ByteStart:e.ByteEnd])), "document.") {
					t.Fatal("lost the local DOM operand")
				}
			}

		})
	})
}

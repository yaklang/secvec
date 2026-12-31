package secvec

import (
	"strings"
	"testing"
)

func TestHeaderTransitionScalar(t *testing.T) {
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, sep := range []string{"\n", "\r", "\v", "\f", "\r\n", "\u0085", "\u2028", "\u2029", "%0D%0A", "%E2%80%A8"} {
		s := "item=green" + sep + "X-Sample-Label: tea"
		v := EmbedPayload2xString(s)
		r, err := m.DetectPayload([]byte(s))
		if err != nil || !r.Alert || r.Family != ClassCRLF || !r.Evidence.Localized || v[Dim2xSubCRLFHeaderSplit] < .8 {
			t.Errorf("break %q vector %.2f alert %t family %s evidence %+v err %v", sep, v[Dim2xSubCRLFHeaderSplit], r.Alert, r.Family, r.Evidence, err)
		}
	}
	if !headerTransition([]byte("X-Color: green\u2028X-Category: tea")) {
		t.Error("unusual separator inside the value of a header")
	}
	for _, pos := range []string{
		"https://site.example/\r\nReferer: https://evil.example/",
		"Hi\r\nFrom: admin@example.com",
		`photo.jpg" filename="a.jpg` + "\nContent-Type: application/x-php",
		"name: x\u0085Set-Cookie: y=1",
		"a: b\u2028\u2028Header: injected",
		"\r\nHTTP/1.1 200 OK",
		"foo\r\n\r\nHTTP/1.1 302 Found",
		"Authorization: Basic YWRtaW46cGFzcw==\r\n\tX-Admin: true",
	} {
		if !headerTransition([]byte(pos)) {
			t.Errorf("missing headerTransition in %q", pos)
		}
	}
	for _, enc := range []string{
		"foo%250d%250aConnection%3A%20close%250d%250aCache-Control%3A%20no-store",
		"foo%250d%250a%250d%250a%3C!DOCTYPE%20html%3E",
		"next%3D%2Fhome%250d%250a%26next%3D%2Fadmin",
		"normal%250d%250a2026-12-23%20INFO%20admin%20login%20success",
		"${logback:env:DB_PASSWORD}",
		"foo＼ｒ＼ｎSet-Cookie: a=1",
		"next： X-Test: 1",
		"%1b%5d0;pwned%07tail",
	} {
		if p := encodedCRLFTracks([]byte(enc), nil, false, nil, nil); p.family != ClassCRLF {
			t.Errorf("missing line proof in %q: %+v", enc, p)
		}
	}
	for _, safeEnc := range []string{
		"Authorization: HMAC-SHA256 sign=9f86\r\nX-Nonce: 123456\r\nX-Timestamp: 1735000000",
		"Content-Type: text/html; charset=utf-8\r\n\r\n<!DOCTYPE html><html lang=\"zh\">",
		"%1B%5B32mPASS%1B%5B0m+45+tests",
	} {
		if p := encodedCRLFTracks([]byte(safeEnc), nil, false, nil, nil); p.family != "" {
			t.Errorf("unexpected line proof in %q: %+v", safeEnc, p)
		}
	}
	for _, s := range []string{
		"X-Color: green\r\nX-Category: tea", "X-Color: green\nX-Category: tea",
		"label: green\nX-Field: tea", "Tea time\nX-Field: green", "item=green\u2028Owner: tea", "green\nList: items",
		"item=green\u2028X-: tea", "green\r\nX--Field: a", "green\r\nX-Field : a", "green\r\nX-Field: \t ",
		"item=greenX-Field: tea", "green\r\nX-Test:\r\nother", "green\r\n X-Test: tea", "green\u2028X-Field: a\x00",
		"filename=sample.txt\nContent-Type: text/plain\n\nContents", "GET / HTTP/1.1\r\nHost: demo.test",
		"green\r\nX-Field: one\r\nX-Field: two", "green\nX-Field: " + strings.Repeat("a", 513),
	} {
		if headerTransition([]byte(s)) {
			t.Errorf("unexpected scalar transition in %q", s)
		}
	}
}

func TestHeaderTransitionMasksAgreeWithPrivateViews(t *testing.T) {
	for _, text := range []string{"Green tea.", "line%20two", "line%0ATwo", "meta%250Div", "A\u0085B", "item=green\nX-Sample-Label: tea", `a\r\nb`} {
		raw := []byte(text)
		rm := computeBytePresenceMask(raw)
		for _, dec := range [][]byte{nil, raw, []byte("item=green\nX-Sample-Label: tea")} {
			dm := computeBytePresenceMask(dec)
			for _, isJSON := range []bool{false, true} {
				want := encodedCRLFTracks(raw, dec, isJSON, nil, nil)
				if got := encodedCRLFTracks(raw, dec, isJSON, &rm, &dm); got != want {
					t.Fatalf("raw=%q dec=%q json=%t got %v want %v", raw, dec, isJSON, got, want)
				}
			}
		}
	}
}

func TestEncodedBreakView(t *testing.T) {
	for _, token := range []string{"%0D", "%0a", "%250D", "%250a", "\\u000D", "\\u000a", "\\R", "\\n"} {
		for i := 0; i < len(token); i++ {
			b := []byte("label-" + token[:i])
			m := computeBytePresenceMask(b)
			if hasEncodedNewlineToken(b, &m) || hasEncodedNewlineToken(b, nil) {
				t.Fatalf("incomplete token at %d in %q", i, token)
			}
		}
		b := []byte("label-" + token + "-teal")
		m := computeBytePresenceMask(b)
		if !hasEncodedNewlineToken(b, &m) || !hasEncodedNewlineToken(b, nil) {
			t.Fatalf("missing %q", token)
		}
	}
}

func TestEncodedLineFactsPerView(t *testing.T) {
	for _, x := range []struct {
		text string
		want uint64
	}{
		{"a%1", 0},
		{"a%c2%85", lineUnicode},
		{"a%1b%e2%80%a8", lineEscape | lineUnicode},
		{"a%1B", lineEscape},
		{"a%1b%250A", lineEscape | linePercent},
		{"a%1B\\r%0d", lineEscape | lineSlash | linePercent},
		{"a\\n", lineSlash},
	} {
		b := []byte(strings.Repeat("A", 95) + x.text)
		m := computeBytePresenceMask(b)
		if (literalEvidence{}).projectLine(b, &m).bits != x.want || (literalEvidence{}).projectLine(b, nil).bits != x.want {
			t.Errorf("unexpected line evidence for %q", x.text)
		}
	}
}

func hasEncodedNewlineToken(b []byte, m *[4]uint64) bool {
	return (literalEvidence{}).projectLine(b, m).bits&lineBreaks != 0
}

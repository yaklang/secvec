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

//go:build minirehs_regions

package secvec

import (
	"fmt"
	"testing"
)

func TestOriginalColumnSignals(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var w HTTPRegionWorkspace
	defer w.Close()
	for _, form := range []bool{false, true} {
		for _, c := range []struct {
			v     string
			flags HTTPContextFlags
		}{
			{"a%00b", HTTPEncodedNUL},
			{"normal", 0},
			{"one%C0two%C1end", HTTPRepeatedInvalidEncoding},
			{"Espa%F1a", 0},
			{"one%C0two%C1end%2", HTTPRepeatedInvalidEncoding},
			{"q%zz", 0},
			{"ordinary%20words", 0},
		} {
			target := "q=" + c.v
			msg := "GET /items?" + target + " HTTP/1.1\r\nHost: store.example\r\n\r\n"
			if form {
				msg = fmt.Sprintf("POST /items HTTP/1.1\r\nHost: store.example\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s", len(target), target)
			}
			a, e := d.DetectInto([]byte(msg), cfg, nil, &w)
			if e != nil {
				t.Fatal(e)
			}
			if got := a.Signals & (HTTPEncodedNUL | HTTPRepeatedInvalidEncoding); got != c.flags {
				t.Errorf("form=%t value=%q flags=%v want=%v", form, c.v, got, c.flags)
			}
		}
	}
}

func TestDeclaredStructuralPathEvidence(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var w HTTPRegionWorkspace
	defer w.Close()
	for _, form := range []bool{false, true} {
		// Private-directory grammar is also exercised in rules_path_test.go.
		for _, tc := range []struct {
			v    string
			want bool
		}{
			{"0x2fEtC0X2Fissue", true}, {"../etc/issue", false},
			{"%uE124etc%ue124issue", true}, {"%u0041etc%u0041issue", false},
			{"0x2fetc0x2fissues", false}, {"0x2fetc0x5cissue", false},
			{"0x5cetc0x5cHOSTS%3F", true}, {"../../docs/hosts", false},
			{"%25uE124etc%25ue124issue", true}, {"ordinary", false},
		} {
			field := "q=" + tc.v
			loc := LocQuery
			msg := "GET /items?" + field + " HTTP/1.1\r\nHost: store.example\r\n\r\n"
			if form {
				loc = LocBody
				msg = fmt.Sprintf("POST /items HTTP/1.1\r\nHost: store.example\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s", len(field), field)
			}
			z, e := d.DetectInto([]byte(msg), cfg, nil, &w)
			if e != nil {
				t.Fatal(e)
			}
			if got := z.Evidence.Kind == HTTPBehaviorSystemPath; got != tc.want || got && (!z.Alert || z.Evidence.Location != loc || z.Evidence.Index < 0) {
				t.Errorf("form=%t v=%q got=%v want=%t", form, tc.v, z.Evidence, tc.want)
			}
		}
	}
}

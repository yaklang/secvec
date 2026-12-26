package secvec

import (
	"fmt"
	"github.com/yaklang/minirehs/ragel"
	"strings"
	"testing"
)

func TestCookieFieldSeparation(t *testing.T) {
	b := &httpParamBatch{regions: &httpRegionBudget{screen: true}, views: &httpParamViews{}}
	b.init()
	var index ragel.CookieNames
	first := " id=a+b%3Bc==; id=2; ID=3; x=\"a;b\"; =z; p.Upper=live; constructor=1"
	_, anomaly := projectCookiePairs([]byte(first), nil, "", b, 24, &index)
	if anomaly || b.stats.CookieDuplicates != 1 || b.stats.CookieAnomalies != 1 || b.stats.CookieFragments != 2 {
		t.Fatalf("bad counts %+v", b.stats)
	}
	if string(b.rawSlices[0]) != "a+b%3Bc==" || b.slots[0].value != "a+b%3Bc==" ||
		string(b.rawSlices[len(b.rawSlices)-1]) != "constructor=1" || b.views.fields[len(b.views.fields)-1].component != httpPair {
		t.Fatal("changed cookie spelling or key role")
	}
	if len(b.identifiers) != 1 || b.identifiers[0].name != "p.Upper" {
		t.Fatal("identifier mismatch")
	}
	_, anomaly = projectCookiePairs([]byte("id=4; Location: example"), nil, "", b, 24, &index)
	if !anomaly || b.stats.CookieDuplicates != 2 || b.stats.CookieFragments != 3 {
		t.Fatal("across field index")
	}
	index.Reset()
	projectCookiePairs([]byte("id=5"), nil, "", b, 24, &index)
	if b.stats.CookieDuplicates != 2 {
		t.Fatal("duplicate leaked to next request")
	}
}

func TestCookieFieldIndexDoesNotLimitFraming(t *testing.T) {
	b := &httpParamBatch{regions: &httpRegionBudget{screen: true}, views: &httpParamViews{}}
	b.init()
	var raw strings.Builder
	for i := 0; i < 75; i++ {
		fmt.Fprintf(&raw, "field%d=abcdefgh; ", i)
	}
	n, _ := extractCookiePairs([]byte(raw.String()), nil, "", b, 24)
	if n != 75 || !b.stats.CookieNamesIncomplete || b.stats.CookieFragments != 0 || len(b.slots) != 75 || b.stats.Incomplete {
		t.Fatalf("n=%d slots=%d stats=%+v", n, len(b.slots), b.stats)
	}
	for i, m := range b.views.fields {
		if i >= len(b.views.cookieMask) && m.cookieProjection != 0 {
			t.Fatal("stale facts after capacity")
		}
	}
}

func TestCookieValueStamp(t *testing.T) {
	for _, body := range []string{"opaque0123", "word%2Bword", "abcd+word", strings.Repeat("N", 345), strings.Repeat("y", 2080), "中文文字", "field==", "alpha   "} {
		s := "K=" + body + "; K2=safe=+==; abc.AAA=valid"
		b := &httpParamBatch{regions: &httpRegionBudget{screen: true}, views: &httpParamViews{}}
		b.init()
		extractCookiePairs([]byte(s), nil, "", b, 24)
		b.flushIdentifiers()
		for i, m := range b.views.fields {
			if m.cookieProjection == 0 {
				continue
			}
			if m.identifier || m.component != httpValueOnly {
				t.Fatal("unrelated projection")
			}
			classes, mask := cookieForms.ClassifyWithMask(b.rawSlices[i])
			if p := b.views.cookieMask[m.cookieProjection-1]; p[0] != mask[0] || p[1] != mask[1] {
				t.Fatal("wrong raw mask")
			}
			if m.wireForm != 0 && m.wireForm != formChecked|uint8(classes) {
				t.Fatal("wrong role forms")
			}
		}
	}
}

func TestCookieAssignmentDoesNotUseNeighbourLength(t *testing.T) {
	for _, tail := range []string{"", "; next=" + strings.Repeat("word", 20)} {
		b := &httpParamBatch{regions: &httpRegionBudget{screen: true}, views: &httpParamViews{}}
		b.init()
		extractCookiePairs([]byte("k=%7B%22onx=blue%7D"+tail), nil, "", b, 24)
		if b.views.fields[0].eventCandidate {
			t.Fatal("short field borrowed length from its neighbour")
		}
	}
}

func TestResponseCookieAttributesStayIsolated(t *testing.T) {
	req := []byte("GET / HTTP/1.1\r\nHost: example.org\r\nCookie: pref=a+b; theme=light\r\n\r\n")
	resp := []byte("HTTP/1.1 200 OK\r\nSet-Cookie: pref=blue; Path=/; Expires=Tue, 02 Mar 2032 12:00:00 GMT; Secure; HTTPOnly; secure\r\nsET-cOOKie: theme=dark; Path=/; SameSite=Lax; Secure\r\nContent-Length: 0\r\n\r\n")
	ws := new(FlowWorkspace)
	f := DissectHTTPInto(req, resp, ws)
	st := ws.ScanStats()
	if st.SetCookieFields != 2 || st.SetCookieAttributes != 8 || st.SetCookieDuplicateAttributes != 1 || st.SetCookieAnomalies != 0 || st.CookieDuplicates != 0 || st.Incomplete {
		t.Fatal(st)
	}
	for _, slot := range f.Params {
		if slot.Location == LocCookie && slot.Value != "a+b" && slot.Value != "light" {
			t.Fatal("response attribute became a request field")
		}
	}
	DissectHTTPInto(nil, []byte("HTTP/1.1 200 OK\r\nSet-Cookie: bare; attr=\"text\r\n\r\n"), ws)
	if got := ws.ScanStats(); got.SetCookieFields != 1 || got.SetCookieAnomalies != 2 || got.SetCookieDuplicateAttributes != 0 || got.Incomplete {
		t.Fatal(got)
	}
	DissectHTTPInto(req, nil, ws)
	if got := ws.ScanStats(); got.SetCookieFields|got.SetCookieAttributes|got.SetCookieAnomalies|got.SetCookieDuplicateAttributes != 0 {
		t.Fatal("stale response")
	}
}

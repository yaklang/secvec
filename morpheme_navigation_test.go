package secvec

import (
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/morpheme"
)

func TestMorphemeRouteOwnership(t *testing.T) {
	var doc morpheme.DocumentFacts
	dst := url.QueryEscape("//static.pages.invalid/icons")
	const base = "shop.example.test"
	for _, v := range []struct {
		head, target string
		match        bool
	}{
		{"/go?to=", dst, true},
		{"/Docs/Continue?next=", dst, true},
		{"https://shop.example.test/redirect?destination=", dst, true},
		{"https://shop.pages.invalid/redirect?destination=", dst, false},
		{"https://shop.example.test/articles?destination=", dst, false},
		{"/notes?next=", dst, false},
		{"/go?caption=", dst, false},
		{"/go?to=", url.QueryEscape("/assets/section"), false},
		{"/go?to=", url.QueryEscape("//shop.example.test/icons"), false},
		{"/go?to=", url.QueryEscape("//static.example.test/icons"), false},
		{"/go?to=", url.QueryEscape(dst), false},
		{"/go?to=", url.QueryEscape("//a.example:99999/items"), false},
		{"/go?to=", dst + "&next=icons", false},
		{"/go?to=", dst + "#about", false},
		{"/go?to=", dst + " and more", false},
		{"/go?to=", dst + "%", false},
		{"example /go?to=", dst, false},
		{"//go?to=", dst, false},
		{"//shop.invalid/go?to=", dst, false},
		{"/" + strings.Repeat("g", morpheme.MaxVerifySpanBytes+1) + "?to=", dst, false},
	} {
		payloadDocumentPlan.Append([]byte(v.head+v.target), defaultTargetSegmentBytes, nil, &doc)
		w := doc.Select(morpheme.FieldSelection{Operand: true})
		if w == nil {
			t.Fatal("missing document operand")
		}
		d := routeReference(w, []byte(base))
		if d.recover != v.match || v.match && (!d.contextual || !d.decoded || d.family != ClassOpenRedirect || int(d.start) != len(v.head) || int(d.end) != len(v.head)+len(v.target)) {
			t.Errorf("%q %q got %+v", v.head, v.target, d)
		}
	}
}

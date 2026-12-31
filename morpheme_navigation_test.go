package secvec

import (
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/secvec/vecplan"
)

func TestMorphemeRouteOwnership(t *testing.T) {
	reader := vecplan.NavigationColumns().Reader()
	dst := url.QueryEscape("//static.pages.invalid/icons")
	const base = "shop.example.test"
	host := vecplan.DestinationHost().Identity([]byte(base))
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
		vecplan.SectionLayout().AppendObserved([]byte(v.head+v.target), defaultTargetSegmentBytes, nil, reader, 0)
		f := reader.Result()
		d := AssessNavigation(&f, &host)
		if !d.Available || d.Recovered != v.match || v.match && (!d.Contextual || !d.Decoded || d.Family != ClassOpenRedirect || int(d.RawStart) != len(v.head) || int(d.RawEnd) != len(v.head)+len(v.target)) {
			t.Errorf("%q %q got %+v", v.head, v.target, d)
		}
	}
}

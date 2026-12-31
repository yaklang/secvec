//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/plans/cookie"
	"testing"

	"github.com/yaklang/secvec/internal/fieldplan"
)

func TestHTTPProtocolIdentityLifetime(t *testing.T) {
	var session FieldSession
	const one = "GET /?tag=sample HTTP/1.1\r\nSec-CH-UA-Platform: \"Linux\" \t\r\nX-Color: \"Linux\"\r\nPriority: u=3\r\nContent-Type: text/plain; charset=utf-8\r\nCookie: n=[]; n=* ; x={}; u=other; a=%5B%5D; X.Tone=[]; constructor=[]\r\n\r\n"
	const two = "GET /?tag=sample HTTP/1.1\r\nSec-CH-UA-Platform: Other\r\nCookie: u=elm; a=red\r\n\r\n"
	for pass, req := range []string{one, two, one} {
		type bound struct {
			r FieldResult
			f httpParamRef
			n int
		}
		var emitted []bound
		raw := []byte(req)
		if err := session.ResetHTTP(plans.FlowRequest, 0, func(r FieldResult) {
			var loc ParamLocation
			var key string
			switch r.Identity.Part {
			case plans.FlowHeaderValue:
				loc = LocHeader
				key = plans.RequestHeaderPlan().Name(r.Identity.Property.ID)
				if r.Identity.Property.Role == plans.HeaderContentType {
					v, _ := r.vectorPtr()
					if shouldAdmitHeaderValue(r.Identity.Property, r.State, v) {
						t.Fatal("projected an unselected media field")
					}
					return
				}
			case plans.FlowCookieValue:
				loc = LocCookie
			default:
				return
			}
			data := raw[r.Facts.RawStart:r.Facts.RawEnd]
			emitted = append(emitted, bound{r, httpParamRef{loc, key, string(data)}, len(data)})
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := session.Feed(raw, true); err != nil {
			t.Fatal(err)
		}
		clear(raw)
		var headers, cookies int
		for i, slot := range emitted {
			f := slot.f
			r := slot.r
			expected := 0
			pair := f.loc == LocCookie && cookieplan.Describe(&r.Item).Pair
			if f.loc == LocCookie && (!r.HasItem || pair != (r.Item.NameMatch)) {
				t.Fatalf("unbound cookie slot %d", i)
			}
			if !pair {
				switch f.loc {
				case LocHeader:
					// Only the two marked fields enter parameter selection.
					// The ordinary media grammar still recognizes Content-Type.
					if f.name == "content-type" {
						t.Fatal("projected an unselected media field")
					}
					expected = fieldplan.ProtocolBook().Dictionary(f.name).Lookup([]byte(f.value))
				case LocCookie:
					expected = fieldplan.ProtocolBook().Dictionary("").Lookup([]byte(f.value))
				}
			}
			if r.constant != expected {
				t.Fatalf("pass %d field %d role %v id %d expected %d", pass, i, f.loc, r.constant, expected)
			}
			if expected == 0 {
				continue
			}
			if f.loc == LocCookie {
				cookies++
			} else {
				headers++
			}
			// The decision can use lengths and binding facts with no field
			// bytes in the batch. Replacing the source cannot change it.
			n := slot.n
			entry, ok := r.boundLiteral(n)
			if !ok || entry == nil {
				t.Fatalf("missing projection for role %v at %d", f.loc, i)
			}
			if _, ok := r.boundLiteral(n + 1); ok {
				t.Fatal("alternate span inherited literal")
			}
			r.Facts.Status |= ragel.Truncated
			if _, ok := r.boundLiteral(n); ok {
				t.Fatal("partial field consumed as a literal")
			}
			r.Facts.Status &^= ragel.Truncated
		}
		if pass == 1 && (headers != 0 || cookies != 0) || pass != 1 && (headers != 2 || cookies != 4) {
			t.Fatalf("pass %d header count %d cookie count %d", pass, headers, cookies)
		}

	}
}

//go:build minirehs_regions

package secvec

import (
	"testing"

	"github.com/yaklang/secvec/internal/fieldplan"
)

func TestHTTPProtocolIdentityLifetime(t *testing.T) {
	var w HTTPRegionWorkspace
	defer w.Close()
	const one = "GET /?tag=sample HTTP/1.1\r\nSec-CH-UA-Platform: \"Linux\" \t\r\nX-Color: \"Linux\"\r\nPriority: u=3\r\nContent-Type: text/plain; charset=utf-8\r\nCookie: n=[]; n=* ; x={}; u=other; a=%5B%5D; X.Tone=[]; constructor=[]\r\n\r\n"
	const two = "GET /?tag=sample HTTP/1.1\r\nSec-CH-UA-Platform: Other\r\nCookie: u=elm; a=red\r\n\r\n"
	for pass, req := range []string{one, two, one} {
		w.views.fields = w.views.fields[:0]
		w.budget = httpRegionBudget{screen: true, decodeBytes: 8192}
		b := &w.frame.batch
		b.regions, b.views = &w.budget, &w.views
		var fd FlowDissection
		dissectHTTP([]byte(req), nil, FlowMeta{}, req, &fd, &w.frame, nil, true)
		var headers, cookies int
		for i, f := range b.slots {
			m := &w.views.fields[i]
			expected := 0
			if !m.identifier && m.component == httpValueOnly {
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
			if int(m.protocolID) != expected {
				t.Fatalf("pass %d field %d role %v id %d expected %d", pass, i, f.loc, m.protocolID, expected)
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
			n := len(b.rawSlices[i])
			b.rawSlices[i] = nil
			entry, ok := w.fieldProtocolEntry(i, n, true)
			if !ok || entry == nil {
				t.Fatalf("missing projection for role %v at %d", f.loc, i)
			}
			if _, ok := w.fieldProtocolEntry(i, n+1, true); ok {
				t.Fatal("alternate span inherited literal")
			}
			m.truncated = true
			if _, ok := w.fieldProtocolEntry(i, n, true); ok {
				t.Fatal("partial field consumed as a literal")
			}
			m.truncated = false
		}
		if pass == 1 && (headers != 0 || cookies != 0) || pass != 1 && (headers != 2 || cookies != 4) {
			t.Fatalf("pass %d header count %d cookie count %d", pass, headers, cookies)
		}
		w.releaseInput()
	}
}

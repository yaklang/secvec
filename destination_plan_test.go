//go:build minirehs_regions

package secvec

import (
	"bytes"
	"testing"
)

func TestDestinationProjectionOwnership(t *testing.T) {
	var w HTTPRegionWorkspace
	var m [3]httpFieldMeta
	raw := []byte("https%3A%2F%2Fassets.example%2Fmenu")
	norm := []byte("https://assets.example/menu")
	views := w.fieldViews(&m[0])
	a := views.reference(false)
	b := views.reference(true)
	if _, ok := a.navigate(raw, navigationDestination); ok {
		t.Fatal("encoded delimiters promoted on wire")
	}
	if r, ok := b.navigate(norm, navigationDestination); !ok || !bytes.Equal(r.host, []byte("assets.example")) {
		t.Fatal("normalized host")
	}
	var buf [128]byte
	text, c := views.navigationText(raw, true, true, buf[:])
	if a == b || a == c || b == c || !bytes.Equal(text, norm) {
		t.Fatal("views not isolated")
	}
	if _, ok := c.navigate(text, navigationDestination); !ok {
		t.Fatal("URI view")
	}
	var short [8]byte
	if _, ref := views.navigationText(raw, true, true, short[:]); ref != a {
		t.Fatal("budget changed")
	}
	copyOfNorm := bytes.Clone(norm)
	w.shareValueFacts(&m[0], &m[1])
	r, ok := w.fieldViews(&m[1]).reference(true).navigate(copyOfNorm, fetchDestination)
	if !ok || &r.host[0] != &copyOfNorm[8] {
		t.Fatal("shared offsets borrowed prior spelling")
	}
	if w.fieldViews(&m[2]).reference(true).ready {
		t.Fatal("facts crossed a field")
	}
	if _, ok := b.navigate([]byte("unrelated"), navigationDestination); ok {
		t.Fatal("stale view")
	}
	w.releaseInput()
	if a.ready || b.ready || c.ready {
		t.Fatal("retained after release")
	}
}

func TestDestinationFieldPolicyOrder(t *testing.T) {
	inputs := []string{"https://store.example/asset.js", "//files.example/path", "HTTP://service.test:81/part#label", "http://user@team.example/index.html", "https://name.example/site?view=plain", "file:name", "https://name.example/a.b?q=.txt", "//name.example/file.txt", "ftp://files.example/part"}
	for _, input := range inputs {
		b := []byte(input)
		for _, use := range []destinationUse{navigationDestination, fetchDestination, incidentalDestination} {
			var r referenceField
			for j := 0; j < 2; j++ {
				if p := r.proof(b, use, nil); p != destinationProof(b, use, nil) {
					t.Fatalf("field role changed %q", input)
				}
				if p := r.resourcePath(b, nil); p != resourcePathProof(b) {
					t.Fatalf("resource evidence changed %q", input)
				}
				if a, ok := r.navigate(b, use); ok {
					if !bytes.Equal(a.host, b[max(r.facts.At+1, r.facts.Start):r.facts.End]) {
						t.Fatal("host span")
					}
				}
			}
		}
	}
}

func TestCookieInteriorSeparateReferences(t *testing.T) {
	var w fieldProjections
	for _, s := range []string{"\"alpha.example:80\"", "\"nested\"quote\"", "\"https://assets.example/notes\"", "\"foo-11\""} {
		w.reset()
		b := []byte(s)
		mask := computeBytePresenceMask(b)
		for _, decoded := range []bool{true, false, true} {
			got, m, r, bits := w.cookieInterior(b, decoded, &mask)
			ok := bits&labelUnquoted != 0
			if ok != (!bytes.Contains(b[1:len(b)-1], []byte{'"'})) {
				t.Fatal(s)
			}
			if ok && (m != computeBytePresenceMask(got) || r == w.reference(decoded)) {
				t.Fatal("cross-view mask")
			}
		}
	}
}

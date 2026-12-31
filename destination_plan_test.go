//go:build minirehs_regions

package secvec

import (
	"bytes"
	"testing"

	"github.com/yaklang/secvec/plans/cookie"
	"github.com/yaklang/secvec/vecplan"
)

func TestDestinationProjectionOwnership(t *testing.T) {
	var fields [3]fieldProjections
	raw := []byte("https%3A%2F%2Fassets.example%2Fmenu")
	norm := []byte("https://assets.example/menu")
	views := &fields[0]
	a := views.reference(false)
	b := views.reference(true)
	if _, ok := projectNavigation(raw, a.read(raw), navigationDestination, false); ok {
		t.Fatal("encoded delimiters promoted on wire")
	}
	if r, ok := projectNavigation(norm, b.read(norm), navigationDestination, false); !ok || !bytes.Equal(r.host, []byte("assets.example")) {
		t.Fatal("normalized host")
	}
	var buf [128]byte
	uri := uriTextPlan.ProjectField(buf[:], raw, nil)
	text, _, valid, known := uri.Read(uriTextPlan)
	if !known || !valid {
		t.Fatal("uncommitted URI spelling")
	}
	c := &views.links[2]
	if a == b || a == c || b == c || !bytes.Equal(text, norm) {
		t.Fatal("views not isolated")
	}
	if _, ok := projectNavigation(text, c.read(text), navigationDestination, false); !ok {
		t.Fatal("URI view")
	}
	wireBeforeLimit := a.facts
	var short [8]byte
	limited := uriTextPlan.ProjectField(short[:], raw, nil)
	if _, _, ok, _ := limited.Read(uriTextPlan); ok || views.reference(false) != a || !a.ready || a.facts != wireBeforeLimit {
		t.Fatal("budget changed")
	}
	copyOfNorm := bytes.Clone(norm)
	// Only the detached reference offsets belong to the shared field.
	shared := fields[1].reference(true)
	*shared = *b
	clear(norm)
	r, ok := projectNavigation(copyOfNorm, &shared.facts, fetchDestination, false)
	if !ok || &r.host[0] != &copyOfNorm[8] {
		t.Fatal("shared offsets borrowed prior spelling")
	}
	if fields[2].reference(true).ready || fields[1].reference(false).ready {
		t.Fatal("facts crossed a field")
	}
	if _, ok := projectNavigation([]byte("unrelated"), &b.facts, navigationDestination, false); ok {
		t.Fatal("stale view")
	}
	views.release()
	if !shared.ready {
		t.Fatal("independent field lost its reference")
	}
	fields[1].release()
	if a.ready || b.ready || c.ready || shared.ready {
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
				if a, ok := projectNavigation(b, r.read(b), use, false); ok {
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
		// The fixture supplies the quote boundaries. The interior has
		// a separate spelling, alphabet, label slot and reference owner.
		got := b[1 : len(b)-1]
		spelling := cookieplan.ReadSpelling(got)
		for _, slot := range []int{1, 0, 1} {
			decoded := slot != 0
			r := &w.inner[slot]
			bits := w.labels.Observe(got, decoded, true)
			ok := bits&vecplan.LabelUnquoted != 0
			if ok != (!bytes.Contains(b[1:len(b)-1], []byte{'"'})) {
				t.Fatal(s)
			}
			if w.labels[slot] != 0 || w.labels[slot+2] != bits || !spelling.Measured || spelling.Width != len(got) {
				t.Fatal("label leaked outside its own view")
			}
			if ok && (spelling.Mask != computeBytePresenceMask(got) || r == w.reference(decoded) || r.read(got) == w.reference(decoded).read(b)) {
				t.Fatal("cross-view mask")
			}
		}
	}
}

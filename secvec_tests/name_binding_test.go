package secvec_tests

import (
	"github.com/yaklang/secvec/vecplan"
	"testing"
)

func TestNameFactsClosed(t *testing.T) {
	var facts vecplan.NameFacts
	for _, name := range []string{"", "f", "F", "file", "fooD", "foo", "next", "target", "__proto__", "__PROTO__x", "a.@type", "a.@Type", "title", "\x00x", "\xff", "a[b].name", "@class", "target.\xff"} {
		facts.Reset()
		if facts != (vecplan.NameFacts{}) {
			t.Fatal("name state survived reset")
		}
		first := facts.Resolve(name)
		if facts.Resolve("different name") != first || facts.Binding != first || first&vecplan.BindingReady == 0 {
			t.Fatal("resolution was not bound to its field")
		}
		for cut := 0; cut <= len(name); cut++ {
			reader := vecplan.FieldNames().Start(nil)
			b := []byte(name)
			reader.Feed(b[:cut], false, nil)
			if status := reader.Feed(b[cut:], true, nil); status != 0 || reader.RawBytes != len(name) {
				t.Fatalf("split %d got %v/%d", cut, status, reader.RawBytes)
			}
			got := vecplan.ProjectName(reader.Bytes, reader.Classes, reader.Forms)
			if got != facts || got.Binding != vecplan.FieldBinding(name) || got.Uses != vecplan.NameForms(b) {
				t.Fatalf("name length %d split %d mismatched %v/%v", len(name), cut, got, facts)
			}
		}
	}
}

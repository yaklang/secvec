//go:build minirehs_regions

package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans/cookie"
)

func TestCookieNameFactScope(t *testing.T) {
	for _, key := range []string{"", "p", "p.Upper", "PD", "PCH", "AC:ed11", "eyJ", "EYJ.Lower", "Class.A", "className", "new[", "a.b[c]", "c.ABC", "title\t", "user.name", "相片", "one\xff"} {
		raw := []byte(key + "=sample; piece; tint=navy")
		cur := cookieplan.ScreenFields().Read(raw)
		var event ragel.ListEvent
		if !cur.Next(&event, nil, false) || event.Equal < 0 {
			t.Fatal("no assignment")
		}
		m := cookieplan.KeyFacts(&event)
		if m&cookieplan.NameBound != 0 {
			if (m&cookieplan.NameKey != 0) != referencePrototypeKey(key) {
				t.Fatalf("key %q", key)
			}
			pair := raw[event.Start:event.End]
			if (m&cookieplan.NameTransfer != 0) != (referenceSerializationPrefix(pair) || referenceTransferPrefix(pair)) {
				t.Fatalf("prefix of %q", key)
			}
			if (m&cookieplan.NameEnvelope != 0) != strings.HasPrefix(key, "eyJ") {
				t.Fatalf("case of %q", key)
			}
		} else if key != "" && !strings.ContainsAny(key, "相片\xff") {
			t.Fatalf("missing ASCII name %q", key)
		}
		if !cur.Next(&event, nil, false) || cookieplan.KeyFacts(&event) != 0 {
			t.Fatal("fragment inherited a name")
		}
		if !cur.Next(&event, nil, false) || cookieplan.KeyFacts(&event) != cookieplan.NameBound {
			t.Fatal("name facts outlived their pair")
		}
	}
}

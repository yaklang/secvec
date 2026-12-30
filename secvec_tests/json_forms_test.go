package secvec_tests

import (
	"strconv"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

// A context label must satisfy both a per-label bound and the total
// domain bound. The scheme and final slash are separate wire bytes.
func TestJSONRoleSeparations(t *testing.T) {
	x := strings.Repeat("b", 63)
	for _, last := range []int{1, 2, 60, 61, 62, 63, 64} {
		domain := x + "." + x + "." + x + "." + strings.Repeat("a", last)
		want := last >= 2 && len(domain) <= 253
		if vecplan.SimpleDomain([]byte(domain)) != want {
			t.Fatalf("domain length %d", len(domain))
		}
		for _, scheme := range []string{"http://", "https://"} {
			for _, suffix := range []string{"", "/"} {
				ctx := scheme + domain + suffix
				if vecplan.JSONContext([]byte(ctx)) != want {
					t.Fatalf("context length %d, label length %d", len(ctx), last)
				}
				raw := []byte(strconv.Quote(`{"@type":"Item","@context":"` + ctx + `"}`))
				q := plans.ReadJSONValue(raw, 0, false)
				if !q.Closed || q.Next != len(raw) || !q.QuotedRecord || q.Bad || (q.LinkedTypes == 1) != want {
					t.Fatalf("embedded length %d roles %d", len(ctx), q.LinkedTypes)
				}
			}
		}
	}
	var key plans.JSONMember
	var role ragel.JSONState
	raw := []byte(`"\u0070ath"`)
	key.Read(raw, 0, role)
	if key.Projected || key.Decoded() != nil {
		t.Fatal("name outside object")
	}
	if !role.Value('{') {
		t.Fatal("object role")
	}
	key.Read(raw, 0, role)
	if !key.Projected || string(key.Decoded()) != "path" {
		t.Fatal("complete member lost")
	}
	key.Read(raw[:len(raw)-1], 0, role)
	if key.Projected || key.Decoded() != nil || key.Next != len(raw)-1 {
		t.Fatal("truncated key retained a sibling's identity")
	}
}

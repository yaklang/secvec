package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestPayloadTemplateVariable(t *testing.T) {
	check := func(raw string, want bool) {
		t.Helper()
		contractBehavior(t, []byte(raw), func(s *contractInterval) {
			if got := s.explained(ClassNoSQLiLDAPi); got != want {
				a := s.event.Parent.Results()
				t.Errorf("variable for %q = %t, want %t active=%x chain=%v id=%d pos=%d:%d", raw, got, want, s.pre.active, a.ChainWords(ragel.TrackRaw), s.z.plan.ids.nosqlOp, s.z.seed.sum.needleRelFrom, s.z.seed.sum.needleRelTo)
			}
			if want {
				s.z.seed.sum.needleRelFrom++
				if s.explained(ClassNoSQLiLDAPi) {
					t.Errorf("accepted a detached cue for %q", raw)
				}
			}
		})
	}
	for _, raw := range []string{
		"{{range $comment := $.Items}}",
		"{{with $comment := .Entry.Body}}",
		"{{if not $comment.Visible}}",
		"{{if eq $comment.Rating 1}}",
		"{{$first := index $comment 1}}",
		"{{$same := eq $comment.ID $item.ID}}",
		`{{template "views/item" $comment.Owner}}`,
		`{{template "views/item" dict "View" "card" "Item" $comment}}`,
	} {
		check(raw, true)
		for _, bad := range []string{raw + " ", raw[:len(raw)-1], raw + raw, "x" + raw, raw + "{{.}}", strings.Replace(raw, "$comment", "$commentary", 1)} {
			check(bad, false)
		}
	}
	for _, raw := range []string{
		"$comment", `{"$comment":"text"}`, "{{ $comment }}", "{{if not $comment.}}",
		"{{range $comment = .Items}}", "{{range $comment := .Items | f}}", "{{if eq $comment.X}}",
		"{{if eq $comment.X $comment.Y}}", "{{$x := bind $comment}}", "{{if not $comment.X..Y}}",
		`{{template "views/item" "$comment"}}`, `{{template "views/item" dict "K" "bad$comment}}`,
		`{{template "/views/item" $comment}}`, `{{template "views/item" $comment.X extra}}`,
		"{{if not $comment" + strings.Repeat(".A", 64) + "}}",
	} {
		check(raw, false)
	}
}

package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestPayloadTemplateVariable(t *testing.T) {
	check := func(raw string, want bool) {
		t.Helper()
		s := newPayloadStream([]byte(raw))
		defer s.close()
		if !s.next() {
			t.Fatalf("template scan failed %v", s.err)
		}
		if got := s.templateVariable(); got != want {
			t.Errorf("variable for %q = %t, want %t active=%x chain=%v id=%d pos=%d:%d", raw, got, want, s.pre.active, s.ws.sc.TrackActiveChainWords(ragel.TrackRaw), s.engine.ids.nosqlOp, s.sum.needleRelFrom, s.sum.needleRelTo)
		}
		if want {
			s.sum.needleRelFrom++
			if s.templateVariable() {
				t.Errorf("accepted a detached cue for %q", raw)
			}
		}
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

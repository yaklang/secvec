package secvec

import (
	"bytes"
	"regexp"
	"testing"
)

var literalRefs = []struct {
	name     string
	shape    ContentShape
	re       *regexp.Regexp
	examples []string
}{
	{"time", ShapeTimestampMember, regexp.MustCompile(`^"[a-zA-Z][a-zA-Z_0-9]{0,62}":[ \t]*"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(Z|[+-]\d{2}:\d{2})",?$`), []string{
		`"created": "2026-05-20T03:28:19+08:00",`, `"Time3":"2026-05-20T03:28:19Z"`, `"issued_at":"2026-05-20T03:28:19-04:30"`}},
	{"quantity", ShapeQuantityLabel, regexp.MustCompile(`^\{[a-zA-Z][a-zA-Z_0-9]{0,62}\} / \{[a-zA-Z][a-zA-Z_0-9]{0,62}\} \pL+$`), []string{
		"{count} / {total} files", "{now} / {max} 条", "{x} / {lim_2} 秒"}},
	{"component", ShapeExportedProperties, regexp.MustCompile(`^<script>[ \t\r\n]*(export[ \t]+(let[ \t]+[a-zA-Z_]\w*[ \t\r\n]*|(?:let|const)[ \t]+[a-zA-Z_]\w*[ \t\r\n]*=[ \t\r\n]*(true|false|null|\d+|"[\w -]*"|'[\w -]*'|\[\]|\{\})[ \t\r\n]*);[ \t\r\n]*)+</script>$`), []string{
		`<script>export let caption;</script>`,
		`<script>export const size = 25; export let open = false;</script>`,
		"<script>\nexport let firstName = 'Blue team';\n export const data_2=[];\n</script>"}},
}

func FuzzStaticContent(f *testing.F) {
	for _, r := range literalRefs {
		for _, x := range r.examples {
			f.Add([]byte(x))
		}
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) == 0 || len(b) > 512 {
			return
		}
		s := newPayloadStream(b)
		defer s.close()
		if !s.next() || len(s.bytes) != len(b) {
			return
		}
		sc := s.ws.sc
		a := describeContent(s.engine, sc, summaryDecodeBytes, ContentCompact)
		trim := bytes.Trim(b, " \t\n\v\f\r")
		var match ContentShape
		for _, r := range literalRefs {
			has := a.Shape&r.shape != 0
			expected := r.re.Match(trim)
			if has && !expected || !has && expected && len(b) <= 256 && sc.Stats.ValidUTF8 {
				t.Fatalf("mismatch for %s proof, got %v want %v", r.name, has, expected)
			}
			if has {
				match |= r.shape
			}
		}
		if payloadLiteral(s.engine, sc, s.pre, ClassCMDi) && match&(ShapeTimestampMember|ShapeQuantityLabel) == 0 ||
			payloadLiteral(s.engine, sc, s.pre, ClassXSS) && match&ShapeExportedProperties == 0 {
			t.Fatal("accepted unrecognized input")
		}
	})
}

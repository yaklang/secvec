package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/secvec/morpheme"
)

// Ordinary server-side page processing is a legitimate configuration.
// A complete association may be surfaced for context, never as proof
// that a file was written or executed.
const pageMapping = "AddHandler server-parsed .shtml"

func TestMorphemeMapping(t *testing.T) {
	var o islandObserver
	model, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{pageMapping, strings.ToUpper(pageMapping), "AddHandler\t server-parsed\t .page .page.en", "AddHandler server-parsed .abc-def"} {
		pre, post := "# pages\r\n  ", "\nAddType text/html .shtml\n"
		input := []byte(pre + s + post)
		r, err := model.DetectPayload(input)
		if err != nil || !r.Alert || r.Family != ClassFileUpload || !r.ContextRequired || r.Source != PayloadFromStructure ||
			r.Incomplete || r.Review || r.Evidence.ByteStart != len(pre) || r.Evidence.ByteEnd != len(pre)+len(s) {
			t.Fatalf("%q wrong relation or location: %+v (%v)", s, r, err)
		}
	}
	for _, s := range []string{
		"image_001.png", ".htaccess", "AddType image/jpeg .jpg", "AddType text/html .shtml", "AddType server-parsed .shtml",
		"AddHandler server-parsed", "AddHandler server-parsed .", "AddHandler server-parsed .a..b",
		"AddHandler server-parsedX .shtml", "AddHandler default .txt", "AddHandler server-parsed\n.shtml",
		"AddHandler server-parsed .shtml is configuration text", "Example\n" + pageMapping, pageMapping + "\ntext",
		"~~~\n" + pageMapping + "\n~~~", "# " + pageMapping, pageMapping + "\n" + pageMapping,
		pageMapping + "\nAction other /pages", pageMapping + "\r", pageMapping + "\x00",
	} {
		x := o.readView([]byte(s), morpheme.ModePayload, islandView{columns: true})
		if d := mappedExtension(x); d.recover || d.family != "" {
			t.Errorf("incomplete or passive configuration accepted: %q", s)
		}
		r, err := model.DetectPayload([]byte(s))
		if err != nil || r.Family == ClassFileUpload {
			t.Errorf("unexpected mapping for %q, err=%v", s, err)
		}
	}
}

package secvec

import (
	"encoding/base64"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"net/url"
	"strings"
	"testing"
)

// A shifted spelling is a separate source. The field must also prove
// the active tag, its destination, close and end of input.
type contractBrowser struct {
	part  ragel.FlowPart
	count int
	facts browserFacts
}

func (c *contractBrowser) CommitField(o ragel.FlowOutput) {
	if o.Identity().Part == c.part {
		c.count++
		c.facts = browserProjection(o)
	}
}

func TestShiftedBrowserDocument(t *testing.T) {
	plan, err := browserPlan()
	if err != nil {
		t.Fatal(err)
	}
	var session ragel.FlowCursor
	shifted := func(input []byte, form bool) bool {
		t.Helper()
		kind := plans.FlowPayload
		if form {
			kind = plans.FlowForm
			input = append([]byte("field="), input...)
		}
		r := contractBrowser{part: ragel.FlowContent}
		if form {
			r.part = plans.FlowFormValue
		}
		err := session.Reset(plan, kind, 0, &r)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := session.Feed(input, true); err != nil || n != len(input) || r.count != 1 || !session.Done() {
			t.Fatalf("shifted form=%t count=%d width=%d/%d: %v", form, r.count, n, len(input), err)
		}
		got, known := r.facts.shiftedDocument()
		if !known {
			t.Fatalf("missing shifted document facts form=%t", form)
		}
		return got
	}
	shift := func(c byte) string {
		return "+" + base64.RawStdEncoding.EncodeToString([]byte{0, c}) + "-"
	}
	open, close := shift('<'), shift('>')
	const tag = "iframe src='https://assets.example.invalid/preview'"
	doc := open + tag + close + open + "/iframe" + close
	if !shifted([]byte(doc), false) || !shifted([]byte(url.QueryEscape(doc)), true) {
		t.Fatal("lost a complete document")
	}
	if shifted([]byte(doc), true) {
		t.Fatal("raw form plus was interpreted as a shift")
	}
	for _, v := range []string{
		doc[:len(doc)-1], doc + " note", doc + "+", "<" + tag + "></iframe>",
		strings.Replace(doc, "src=", "data-src=", 1), strings.Replace(doc, "/iframe", "/span", 1),
		strings.Replace(doc, "iframe ", "iframe sandbox ", 1), strings.Replace(doc, "https:", "name:", 1),
		strings.Replace(doc, "assets", strings.Repeat("x", 260), 1),
	} {
		if shifted([]byte(v), false) || shifted([]byte(url.QueryEscape(v)), true) {
			t.Errorf("accepted incomplete or inert input %q", v)
		}
	}
}

func TestFoldedEntityCall(t *testing.T) {
	for _, expr := range []string{"confirm&lpar;19&rpar;", "prompt&#40;12&#x29;"} {
		if !foldedEntityCall([]byte("<script>" + expr + "</script>")) {
			t.Error("lost paired punctuation")
		}
	}
	for _, s := range []string{
		"<script>confirm&lpar;19)</script>", "<script>confirm&lpar;1&#</script>",
		"<script>book&lpar;19&rpar;</script>", "<script>confirm&#40;7&#41</script>",
		"<script type='application/json'>confirm&lpar;19&rpar;</script>",
		"<script src='file.js'>confirm&lpar;19&rpar;</script>",
		"<script>confirm&lpar;19</script><script>&rpar;</script>",
	} {
		if foldedEntityCall([]byte(s)) {
			t.Errorf("unexpected decoded action %q", s)
		}
	}
}

func TestEncodedBrowserDocument(t *testing.T) {
	data := func(body string) string {
		return "data:text/html;base64," + base64.StdEncoding.EncodeToString([]byte(body))
	}
	for _, body := range []string{"<script>confirm(23)</script>", "<svg onload=\"confirm(23)\">"} {
		for _, s := range []string{body, data(body)} {
			if encodedBrowserDocument([]byte(s), false) != (body != s) {
				t.Errorf("wrong raw disposition %q", s)
			}
			v := s
			for depth := 1; depth <= 4; depth++ {
				v = url.PathEscape(v)
				if !encodedBrowserDocument([]byte(v), true) {
					t.Errorf("lost level %d in %q", depth, s)
				}
			}
			if encodedBrowserDocument([]byte(url.PathEscape(v)), true) {
				t.Errorf("exceeded decode cap")
			}
		}
	}
	for _, s := range []string{"<script>confirm(23)", "Example <script>confirm(23)</script>", "<span>prompt(9)</span>", "<script type='text/plain'>confirm(23)</script>", "<script>confirm(23)</script> details", "<body onload='unrelated(3)'>", "<body onload='prompt(4)' disabled>", "<img alt='prompt(3)'>", "<script>confirm(23)\x00</script>"} {
		if encodedBrowserDocument([]byte(data(s)), false) || encodedBrowserDocument([]byte(url.PathEscape(s)), true) {
			t.Errorf("promoted incomplete or inert input %q", s)
		}
	}
	if encodedBrowserDocument([]byte(data("<script>confirm(23)</script>")+"="), false) {
		t.Error("accepted excess padding")
	}
}

func TestFoldedBrowserActionOwnership(t *testing.T) {
	for _, s := range []string{
		"＜script type='module'＞confirm(38)＜/script＞",
		"＜img alt='>' src='/local' onerror='confirm(38)'＞",
		"＜SVG/onload=confirm(38)/＞",
		"＜input onfocus='confirm(38)' autofocus＞",
		"＜button autofocus onfocus='confirm(38)'＞＜/BUTTON＞",
		"＜iframe src='javascript:confirm(38)'＞＜/iframe＞",
		"＜span style='margin: expression(confirm(38));'＞",
	} {
		if p := foldedScalarProof([]byte(s)); p.family != ClassXSS || p.chain != "folded_browser_action" {
			t.Errorf("%q: %+v", s, p)
		}
	}
	for _, s := range []string{
		"＜script type='application/json'＞confirm(38)＜/script＞",
		"＜img alt='onerror=confirm(38)'＞",
		"＜img onerror='' onerror='confirm(38)'＞",
		"＜img onerror onerror='confirm(38)'＞",
		"＜img onerror='confirm(38)＞",
		"＜img alt='hello'＞＜img onfocus='confirm(38)'＞",
		"＜input onfocus='confirm(38)'＞",
		"＜input autofocus disabled onfocus='confirm(38)'＞",
		"＜button autofocus onfocus='confirm(38)'＞＜/select＞",
		"＜input value='javascript:confirm(38)'＞",
		"＜span style='color: red' title='expression(confirm(38))'＞",
		"＜span style='margin: expression(confirm(38);'＞",
		"＜iframe data-src='javascript:confirm(38)'＞",
	} {
		if p := foldedScalarProof([]byte(s)); p.family != "" {
			t.Errorf("inactive or incomplete %q: %+v", s, p)
		}
	}
}

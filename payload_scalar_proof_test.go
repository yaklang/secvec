package secvec

import (
	"strings"
	"testing"
)

func TestFoldedScalarRoles(t *testing.T) {
	for _, gap := range []string{"\u00a0", "\u2006", "\u2028", "\u2029", "\u3000", "\r"} {
		if p := foldedScalarProof([]byte("47;" + gap + "ｐｗｄ")); p.family != ClassCMDi {
			t.Errorf("missing interrupted operation with %q", gap)
		}
	}
	for _, input := range []string{
		"看板：订单查询", "商品　１２３", "book\u200bmark;id", "Report \u00a0 27",
		"ｉｄ", "Ｄｉｒ", "资料；ｐｗｄ", "12;\xffpwd", "5;ｐｗｄ report", "7;" + strings.Repeat(" ", maxNumericView) + "ｐｗｄ",
	} {
		if p := foldedScalarProof([]byte(input)); p.family != "" {
			t.Errorf("unbound folded proof %q: %v", input, p)
		}
	}
}

func TestScriptResourceOwnership(t *testing.T) {
	const path = "//assets.example.invalid/tool.js"
	if got := foldedScalarProof([]byte("<ｓｃｒｉｐｔ src=\"" + path + "\"></script>")).chain; got != "external_script" {
		t.Fatalf("script src not associated: %q", got)
	}
	for _, v := range []string{
		"<script src='" + path + "'></script>",
		"<script src='" + path + "' crossorigin='anonymous'></script>",
	} {
		if browserScalar([]byte(v)) != "" || foldedScalarProof([]byte(v)).family != "" {
			t.Errorf("ordinary resource promoted %q", v)
		}
	}
	for _, v := range []string{
		"<script data-src='" + path + "'></script>", "<script src='/scripts/local.js'></script>",
		"<script src='" + path + "' type='application/json'></script>",
		"<script src='" + path + "' src='local'></script>", "<script src='" + path + "'></div>",
		"<script src='" + path + "' />", "<span title='" + path + "'></span>",
	} {
		if foldedScalarProof([]byte(strings.Replace(v, "<script ", "<ｓｃｒｉｐｔ ", 1))).chain == "external_script" {
			t.Errorf("unexpected live script: %s", v)
		}
	}
}

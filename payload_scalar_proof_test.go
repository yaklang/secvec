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
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{"αdmin＊（｜（ｕｉｄ＝＊））", ClassNoSQLiLDAPi},
		{"𝐜𝐧＝＊）（ｕｉｄ＝＊", ClassNoSQLiLDAPi},
		{"(ｏｂｊｅｃｔＣｌａｓｓ=*)", ClassNoSQLiLDAPi},
		{"c\u0301m\u0301d\u0301 \u0301/\u0301c\u0301 \u0301w\u0301h\u0301o\u0301a\u0301m\u0301i\u0301", ClassCMDi},
		{"a\u0301d\u0301m\u0301i\u0301n\u0301'\u0301-\u0301-\u0301", ClassSQLi},
		{"αdmιn'--", ClassSQLi},
		{"％２ｅ％２ｅ／％２ｅ％２ｅ／ｅｔｃ／ｐａｓｓｗｏｒｄ", ClassPathTraversal},
	} {
		if p := foldedScalarProof([]byte(tc.raw)); p.family != tc.want {
			t.Errorf("foldedScalarProof(%q) = %+v, want %s", tc.raw, p, tc.want)
		}
	}
	for _, input := range []string{
		"看板：订单查询", "商品　１２３", "book\u200bmark;id", "Report \u00a0 27",
		"ｉｄ", "Ｄｉｒ", "资料；ｐｗｄ", "12;\xffpwd", "5;ｐｗｄ report", "7;" + strings.Repeat(" ", maxNumericView) + "ｐｗｄ",
		"(cn=*)", "café", "https://example.org/path",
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

func TestScalarDecodeMaskFollowsEmittedBytes(t *testing.T) {
	for _, tc := range []struct {
		in   string
		form bool
		want string
	}{
		{"A+B%2B%20%00", true, "A B+ %00"},
		{"A+B%2B%20%00", false, "A+B+ %00"},
		{"%E6%96%87%E4%BB%B6%2Etxt", true, "文件.txt"},
		{"letter%09%0A%0D", false, "letter\t\n\r"},
	} {
		var storage [128]byte
		var mask, want [4]uint64
		b, ok := singlePercentDecodeKeepNulMask([]byte(tc.in), tc.form, storage[:0], &mask)
		for _, c := range []byte(tc.want) {
			want[c>>6] |= uint64(1) << (c & 63)
		}
		if !ok || string(b) != tc.want || mask != want {
			t.Errorf("decoded %q into %q, mask %x, want %q, mask %x", tc.in, b, mask, tc.want, want)
		}
	}
}

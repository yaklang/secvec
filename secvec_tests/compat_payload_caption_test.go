//go:build secvec_accuracy_wip

package secvec_tests

import (
	"testing"

	"github.com/yaklang/secvec"
)

func TestCaptionDisposition(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		value string
		kind  secvec.TextFragment
	}{
		{"说明：1 AND 1=1 会被拦截", secvec.TextSQLCaption},
		{"示例：62 or 19<>27 相邻数字", secvec.TextSQLCaption},
		{"日志：SELECT id FROM orders 耗时 12ms", secvec.TextSQLCaption},
		{"示例：SELECT * FROM orders WHERE id=1", secvec.TextSQLCaption},
		{"表达式 (a+b)=c", secvec.TextFormulaCaption},
		{"公式 (x=1) AND (y=2)", secvec.TextFormulaCaption},
		{"见文档 javascript: 伪协议说明", secvec.TextMarkupCaption},
		{"HTML 转义：&lt;script&gt;", secvec.TextMarkupCaption},
		{"msg: user<script> 标签被转义", secvec.TextMarkupCaption},
		{"alert(1)", secvec.TextScriptExample},
		{"onerror=alert(1)", secvec.TextScriptExample},
		{"javascript:alert(1)", secvec.TextScriptExample},
		{"&#60;script&#62;alert(1)&#60;/script&#62;", secvec.TextScriptExample},
		{`\u003cscript\u003ealert(1)\u003c/script\u003e`, secvec.TextScriptExample},
	} {
		b := []byte(tc.value)
		if x := secvec.ClassifyTextFragment(b); x != tc.kind {
			t.Errorf("%q: kind %d", tc.value, x)
		}
		d, err := m.DetectPayload(b)
		if err != nil || d.Alert != (tc.kind == secvec.TextScriptExample) {
			t.Errorf("%q: alert %v review %v family %s err %v", tc.value, d.Alert, d.Review, d.Family, err)
		}
	}
	for _, s := range []string{
		"说明：1 and 1=1", "说明：1 AND 1=1 会被拦截 --", "公式 (a+b)=c; command",
		"1 AND 7=7", "示例：SELECT * FROM t WHERE id=7 OR 9=9",
		"msg: user<script>notify(2)</script> 标签被转义", "见文档 javascript: alert(1) 伪协议说明",
		"HTML 转义：&lt;script&gt;alert(1)", "<script>alert(1)</script>", "<img onerror=alert(1)>",
		"alert(1);other()", "onerror=alert(1)//", "javascript:alert(1)\x00", "alert(1)\n",
	} {
		if x := secvec.ClassifyTextFragment([]byte(s)); x != secvec.TextUnclassified {
			t.Errorf("%q: unexpected exemption %d", s, x)
		}
	}
}

//go:build secvec_accuracy_wip

package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/secvec"
)

func TestDocumentReferencePreservesSeparateEvidence(t *testing.T) {
	model, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	guide := strings.Repeat("本节介绍常见条件查询的写法和构建工具的使用方法。\n**CASE WHEN 条件：**\n请参考 `builder -o $(which tool) ./reports/main.txt` 的说明。\n\n", 28)
	for _, text := range []string{guide, strings.ReplaceAll(guide, "**CASE WHEN 条件：**\n", "")} {
		if d, err := model.DetectPayload([]byte(text)); err != nil || d.Alert || d.Review || d.Incomplete || d.ScannedBytes != len(text) {
			t.Fatalf("unexpected decision for repeated examples: %v %v %v", err, d.Family, d.Evidence)
		}
		const item = "item=../../../../etc/passwd"
		for _, raw := range []string{text + item + "\n\n" + text, item + "\n\n" + text, text + item} {
			d, err := model.DetectPayload([]byte(raw))
			e := d.Evidence
			if err != nil || !d.Alert || d.Family != secvec.ClassPathTraversal || d.Incomplete || d.ScannedBytes != len(raw) || d.Segments < 2 || !e.Localized || e.ByteEnd > len(raw) ||
				e.ByteStart < 0 || e.ByteStart >= e.ByteEnd || !strings.Contains(raw[e.ByteStart:e.ByteEnd], "etc/passwd") {
				t.Fatalf("lost independent evidence: %v %v %v %v", err, d.Family, e, d.Alert)
			}
		}
	}
}

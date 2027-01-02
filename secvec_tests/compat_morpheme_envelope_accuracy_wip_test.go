//go:build secvec_accuracy_wip

package secvec_tests

import (
	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/secvec"
	"strings"
	"testing"
)

func TestMorphemeTextHeaderRange(t *testing.T) {
	const s = "POST /report/items HTTP/1.1\r\nHost: test.example\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 13\r\n\r\npage=2&size=8"
	o := morpheme.NewWorkspace()
	w := reduceEvidenceField(o, []byte(s), morpheme.ModePayload, morpheme.FieldRequest{})
	for _, header := range []string{"\r\nHost:", "\r\nContent-Type:", "\r\nContent-Length:"} {
		start := strings.Index(s, header)
		end := start + len(header)
		e := secvec.PayloadMatch{Localized: true, ByteStart: start, ByteEnd: end}
		if !e.SupportedRecordHeader(w) {
			t.Fatalf("valid header %q", header)
		}
		for _, bad := range []secvec.PayloadMatch{{Localized: true, ByteStart: start + 2, ByteEnd: end}, {Localized: true, ByteStart: start, ByteEnd: end + 1}, {Localized: true, Decoded: true, ByteStart: start, ByteEnd: end}, {ByteStart: start, ByteEnd: end}, {Localized: true, ByteStart: 0, ByteEnd: len(s)}} {
			if bad.SupportedRecordHeader(w) {
				t.Fatal("unrelated evidence discharged")
			}
		}
	}
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	result, err := m.DetectPayload([]byte(s))
	if err != nil || result.Alert || result.Review || result.Incomplete || result.Family != "" {
		t.Errorf("form text: alert=%t review=%t source=%v family=%s chain=%s span=%d..%d err=%v", result.Alert, result.Review, result.Source, result.Family, result.Evidence.DominantChain, result.Evidence.ByteStart, result.Evidence.ByteEnd, err)
	}
}

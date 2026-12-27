//go:build minirehs_regions

package secvec

import (
	"bytes"
	"encoding/base64"
	"testing"
)

func TestTextTransferViews(t *testing.T) {
	for _, s := range []string{"xxxxxxxx上海公开记录", "Monthly report", "Q3\tReview\nComplete", "四月报告"} {
		for _, codec := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			src := []byte(codec.EncodeToString([]byte(s)))
			var out [80]byte
			n := decodeHTTPBase64(out[:], src)
			if !mayDecodePrintableUTF8B64Lead(src) || !mayHaveQueryBodyEncodedScalar(src) || !bytes.Equal([]byte(s), out[:n]) {
				t.Fatalf("text projection len=%d, n=%d", len(src), n)
			}
			if decodeHTTPBase64(out[:n-1], src) != 0 {
				t.Fatal("short destination certified")
			}
		}
	}
	for _, s := range []string{"notes\u0000today", "monthly report\u007f", "invalid \xc0\x81"} {
		src := []byte(base64.StdEncoding.EncodeToString([]byte(s)))
		var out [80]byte
		if decodeHTTPBase64(out[:], src) != 0 {
			t.Fatal("invalid text")
		}
	}
}

func TestTextTransferAssignmentIsolation(t *testing.T) {
	var views fieldProjections
	var meta httpFieldMeta
	views.meta = &meta
	raw := []byte("group=%61%62%63%64%65%66")
	mask := computeBytePresenceMask(raw)
	if p := views.encodedMasked(raw, &mask); p.family != "" || !meta.noEncodedProof {
		t.Fatal("plain value")
	}
	if views.used[0] != 0 || views.used[1] != 0 {
		t.Fatal("subspan claimed a complete field")
	}
	views.release()
	raw = raw[6:]
	mask = computeBytePresenceMask(raw)
	if p := views.encodedMasked(raw, &mask); p.family != "" {
		t.Fatal("plain value")
	}
	if b, _, ok, known := views.lane[0].Read(uriTextPlan); !known || !ok || string(b) != "abcdef" {
		t.Fatal("full spelling was not shared")
	}
	views.release()
	if _, _, _, known := views.lane[0].Read(uriTextPlan); known {
		t.Fatal("field leaked")
	}
}

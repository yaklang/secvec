//go:build minirehs_regions

package secvec

import (
	"bytes"
	"encoding/base64"
	"github.com/yaklang/minirehs/ragel"
	"testing"
)

func FuzzBase64JSON(f *testing.F) {
	for _, s := range []string{"e30=", "e31=", "W10=", "Ww==", "e31bXQ==", "e30=\n\r\n\r", "e30A", "e30=e30=", "eA==", "W\r\n=WQ=="} {
		f.Add([]byte(s), uint16(128))
	}
	f.Fuzz(func(t *testing.T, raw []byte, budget uint16) {
		if len(raw) > 1<<17 {
			return
		}
		limit := int(budget) + 1
		b := httpParamBatch{regions: &httpRegionBudget{decodeBytes: limit}}
		dst := b.allocScratch(min(limit, len(raw)))
		decoded := ragel.StandardBase64(raw, dst)
		if decoded.Status != 0 || decoded.Written == 0 || dst[0] != '[' && dst[0] != '{' {
			dst = nil
		} else {
			dst = dst[:decoded.Written]
			b.stats.Base64JSONBytes += len(raw)
		}
		x, err := base64.StdEncoding.Strict().DecodeString(string(raw))
		valid := err == nil && len(x) > 0 && (x[0] == '{' || x[0] == '[') && len(x) <= limit && base64.StdEncoding.EncodeToString(x) == string(raw)
		if valid != (dst != nil) || valid && (!bytes.Equal(dst, x) || b.stats.Base64JSONBytes != len(raw)) || !valid && b.stats.Base64JSONBytes != 0 {
			t.Fatalf("mismatch %d/%d => %d valid=%t", len(raw), limit, len(dst), valid)
		}
	})
}

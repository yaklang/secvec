//go:build minirehs_regions

package secvec_tests

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"strings"
	"testing"

	sv "github.com/yaklang/secvec"
)

func columnVectorHash(v sv.PVec2x) string {
	var w [512]byte
	for i, x := range v {
		binary.LittleEndian.PutUint32(w[i*4:], math.Float32bits(x))
	}
	return fmt.Sprintf("%x", sha256.Sum256(w[:]))
}

func TestFieldColumnDecodeSpan(t *testing.T) {
	want := []string{"646577a7ddcd79c86cc8ef5be3492b2d136335f383d2ab4e5fc51d7ea5b2e79f", "5423778bdd85afad196c89dad6e4c0caaccced672432dcafa45e839184461a1a", "7bc2e1b258eea07895b5caa47a0a9fc94268d11f1e8e27344ec4ae9b8fd20c86", "bafd50174502b04863a88cef055586a077391354cd87d9b053c5c1602bf59ad3"}
	for i, s := range []string{"%20note+" + strings.Repeat("tone+", 340) + " please", "alpha+" + strings.Repeat("tone+", 340) + "%20end", "blue~green", "note%20zero%00end"} {

		if columnVectorHash(sv.EmbedPayload2xString(s)) != want[i] {
			t.Fatalf("column=%d", i)
		}
	}
}

package secvec_tests

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"testing"

	sv "github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
)

// Fixed outside this test with SecVec 94ab1ff and Minirehs 1436989, both
// build modes. The core and wide digests come from independent EmbedPayload
// and EmbedPayload4x calls. Check the 128-coordinate prefix separately.
func TestFieldShapeVectors(t *testing.T) {
	rows := []struct{ text, core, digest string }{
		{"April special! Tea and cake for $5.00 at 10:30", "0d8ecfeabaaf58eda2de984c5add18ace17050174d1492773a27c2954aeea51b", "151437110d838f31f53c6c38c28892b769bf4e9917e41475f58add523e913e7a"},
		{"Good day! See https://example.org/news today.", "bef44936aba1829d407ae93ca967bb2c6e52d26b2fd639e35b79e479bfb62a32", "f3f7483e4721452aa836b43bbca8d90768ced3da6ee942e38d8e7eb58a36d987"},
		{"A < B, B < C. Total = 1500 units.", "ceba9a670b7acf81db336dec55d8962d22fce2679c1012fc3f68353d4103b4bd", "1362acba41bcca7cebdfd6c7d1c2426c7ec761e00adbd7813dc28b3e8dd27aa0"},
		{"row[0] = \"42 apples\", region: \"north\"", "ce249ad60c91f3ead832acdd7278fed874b537b6edf566b3f885f8d7cdd2d753", "bade0573f23316de9426d544fb8c38ad5ae3b7676b4fbfd77a92b41f671c8410"},
		{"C:\\Users\\home\\notes.txt", "596d783f2433a4975099a6068378dc1b063df6c1739c8271e4cf1449e0b5ade3", "a0fa9cbe5734c48b11482edda4b3c70af789b7e3c216eb47525f104c259c4aba"},
		{"My colors are #ACED05 and #FE0029, day 5.", "ae1495752c228f6df96201150240e7941170853f2e37867bae0b3a21f2ba5f55", "511b32c97ac8c894b1ecf1e84c6a1ffbba3e83cd0bff00920dbe8adfb80a85cd"},
		{"a 0 c 0 e 1 d 5 1.4 elementary", "e4aa0dccccffa258dbb883d8445945afc9b6e458e240f805e785872ce4ccede6", "e07c61ac916cb6a33d02ab8ab2d1aa2a292b6a76126b5f46b5c763c88f684100"},
		{"Annual report for team_A_2026. amount: \"100\"", "974f7905acc8773277ac5a26ff4fa56a92df6f5d8060a77c1a9f2d96e420275b", "c76721f87d89a1a0525bd0a90202d9386c64720abfa8c33cca003b68d32a7fce"},
		{"The family went to school. Hello!\nSee you.", "7602d4119b707a4a6eefb9012df46c78bd83819bac457cd637aae96ee3c6022e", "cf3c86662d94ed582ec68f85e056fa891121f531fd982db43f59e4c0cdb636d0"},
		{"a%20note%21%20The%20time%20is%2012%3A30.", "15d846737256b27d2c4e7319169913c45476dd5b6035167fe78f5b780796e018", "8f973ca8b73b40732c57ba1baf393ca105c3cd91c076b0b632937acc0cbf802e"},
		{"data = [ \"mango.tea\", \"green\" ]", "d1ee028997a2f49a9f09aaa88952e0a1a1394eb5a45192b852e4a629bafe3296", "e308323d2e89713d5f77cd5742cf08efb2b410215aa16a409b8f81b418b035ac"},
		{"Two labels can be x:y and z:w! Issue 5.0.", "33409e7d2fcd29a2d3d5b8078c05bf8c51dcc01b86e29de95667f6d8aa3aba72", "fdef2f10d9b2de7b25e8d134f9eb888e645535df68574f3f91b6968a1b9af488"},
		{"language: \"English\", count: 45, active: true", "155fbda4ec30af424d9dc11196f388ce328e44d0dfabfecb40cce8fe1f227248", "9041b3a917df21b2af0df2111df08f2e7b3bca06a20670de2215bdf31d9d6b7b"},
		{"Chapter 4.5 <p>great</p> New offer!", "14552dbf057f1e65cf920a731b2fa6d7b54a8a731b7605d25f4bcfa10ccffd59", "e4cee0cad3fab52dba4350aa88b920334dcfa5f4bf40017ca3872e5299b6963b"},
		{"a < b && b < c, x > 2.0", "43d1969a505d1bcf658861960054702ab5b40028dcc7de2a8cc7f83c9d6bc7f0", "0c18be81990d67dffb87b32f355fc06adee1f44c0dd187878ba5ab2de8246278"},
		{"sales%20report%21%20price%3A%20%225.00%22", "378b1ecc1f283950d63f1056a001cd42c7a64e0139dbd8fd4bca421079e523aa", "90754164604e83118dabafc4b5bfc4459ab984bbb7ccb84717700f4cdb4a4e21"},
		{"7 %2B 8.%20Wow%21", "2e8d554388d0b80729fa3169765dbf94cd890ee8d5073cb5b1abfc25c07f67d9", "6b3df5106bbcb52073ad36024f83892688db844390a859b981e0b2451c6d3d7c"},
	}
	var r sv.FieldSession
	for i, row := range rows {
		for _, cut := range []int{1, len(row.text) / 2, len(row.text)} {
			var got sv.FieldResult
			count := 0
			if err := r.Reset(plans.FlowPayload, 3, func(f sv.FieldResult) { got = f; count++ }); err != nil {
				t.Fatal(err)
			}
			input := []byte(row.text)
			for n := 0; n < len(input); n += cut {
				end := min(n+cut, len(input))
				if _, err := r.Feed(input[n:end:end], end == len(input)); err != nil {
					t.Fatal(err)
				}
				clear(input[n:end])
			}
			core, ready := got.Vector64()
			if !ready || count != 1 {
				t.Errorf("row %d cut %d count=%d core unavailable missing=%x", i, cut, count, got.Projection.Missing)
				break
			}
			var low [64 * 4]byte
			for j, x := range core {
				binary.LittleEndian.PutUint32(low[j*4:], math.Float32bits(x))
			}
			if fmt.Sprintf("%x", sha256.Sum256(low[:])) != row.core {
				t.Errorf("row %d cut %d core mismatch", i, cut)
			}
			mid, ok := got.Vector()
			if !ok {
				t.Errorf("row %d cut %d 128d unavailable", i, cut)
				break
			}
			v, ok := got.Vector4x()
			if !ok || count != 1 {
				t.Errorf("row %d cut %d count=%d missing=%x", i, cut, count, got.Projection.Missing)
				break
			}
			var w [1024]byte
			for j, x := range v {
				if j < len(mid) && math.Float32bits(mid[j]) != math.Float32bits(x) {
					t.Errorf("row %d cut %d 128d mismatch at %d", i, cut, j)
				}
				binary.LittleEndian.PutUint32(w[j*4:], math.Float32bits(x))
			}
			if fmt.Sprintf("%x", sha256.Sum256(w[:])) != row.digest {
				t.Errorf("row %d cut %d mismatch", i, cut)
			}
		}
	}
}

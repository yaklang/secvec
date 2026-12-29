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

// Frozen 94ab1ff/1436989 coordinates. Joined spellings affect the whole
// transaction while the public parameter keeps its own field identity.
func TestFieldHTTPColumnContract(t *testing.T) {
	var w sv.FlowWorkspace
	for _, tc := range []struct {
		phrase  string
		partial float32
	}{
		{"red and turquoise", .28}, {"red or green", .28}, {"red andy blue", 0}, {"red having blue", .28},
		{"red and green and city", .28}, {"red xor green", .28}, {"red and", 0}, {"and blue", 0},
	} {
		text := strings.ReplaceAll(tc.phrase, " ", "+")
		req := "GET /?color=" + text + " HTTP/1.1\r\n\r\n"
		msg, rows := sv.DissectHTTPParamsInto([]byte(req), nil, &w)
		if len(rows) != 1 || len(msg.Params) != 1 {
			t.Fatal("field cardinality", len(rows))
		}
		ref := sv.EmbedPayload2xString(tc.phrase)
		if ref[25] != tc.partial || ref[65] != tc.partial || ref[76] != .94 {
			t.Fatalf("phrase=%q partial=%g,%g prose=%g", tc.phrase, ref[25], ref[65], ref[76])
		}
		for i := 0; i < 88; i++ {
			bits := math.Float32bits(ref[i])
			if math.Float32bits(rows[0][i]) != bits || math.Float32bits(msg.Params[0].Vec2x[i]) != bits {
				t.Fatalf("phrase=%q dim=%d", tc.phrase, i)
			}
		}
		st := w.ScanStats()
		if st.ProjectedFields != 1 || st.PayloadBatches != 0 {
			t.Fatalf("phrase=%q projected=%d batches=%d", tc.phrase, st.ProjectedFields, st.PayloadBatches)
		}
	}
}
func TestFieldHTTPInsertedSlot(t *testing.T) {
	var w sv.FlowWorkspace
	for _, tc := range []struct {
		path   string
		slots  int
		digest string
	}{
		{"/docs/~notes/2020", 4, "a7bfe1b2c46f311de285e72cc233ea1301acacd2ed2d1e3c8952dc99b4fcd5a6"},
		{"/2024/notes~1", 4, "0cf81ee2a7a2297aa21cd999a8a0b228070ecf36c4b95f728d2cc5d57a08e826"},
		{"/a%20b", 4, "11f2f8605a706ada225c7ff76d3736f056dbae0beb820beca6f4390c2ace31c7"},
		{"/a~b", 3, "bc6dd96be24ea075ff48cd396d7ff3372306c65b9e688d24dcb20b23243cdc02"},
		{"/records", 3, "0fa14d13a079af68d44120c54e232f6b5464072d534b9315be0bb72f387bdfe4"},
	} {
		q := "GET " + tc.path + "?page=3&name%20long=bright+green&sort=old HTTP/1.1\r\nHost: example.org\r\n\r\n"

		msg, _ := sv.DissectHTTPParamsInto([]byte(q), nil, &w)
		if len(msg.Params) != tc.slots || columnVectorHash(msg.Vec2x) != tc.digest {
			t.Errorf("path=%q count=%d", tc.path, len(msg.Params))
		}
	}
}
func TestFieldColumnDecodeSpan(t *testing.T) {
	want := []string{"646577a7ddcd79c86cc8ef5be3492b2d136335f383d2ab4e5fc51d7ea5b2e79f", "5423778bdd85afad196c89dad6e4c0caaccced672432dcafa45e839184461a1a", "7bc2e1b258eea07895b5caa47a0a9fc94268d11f1e8e27344ec4ae9b8fd20c86", "bafd50174502b04863a88cef055586a077391354cd87d9b053c5c1602bf59ad3"}
	for i, s := range []string{"%20note+" + strings.Repeat("tone+", 340) + " please", "alpha+" + strings.Repeat("tone+", 340) + "%20end", "blue~green", "note%20zero%00end"} {

		if columnVectorHash(sv.EmbedPayload2xString(s)) != want[i] {
			t.Fatalf("column=%d", i)
		}
	}
}

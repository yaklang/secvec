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

func entryFixtures() []string {
	var out = []string{
		"", "42", "café + tea%20service", "商品编号 ３２１", "\x00\x01\x02\x7f", "indigo\r\n\r\nnew entry\n",
		"Today's notice\n\n~~~\nnotes, 10 products\n~~~\n\nand more prose",
		"Hello GMB choices that end with GBMB",
		"__halt_compiler is not a reserved word in \"C\": 87.",
		"<!ENTITY ingredient \"dark chocolate\">",
		"<!DOCTYPE catalog [<!ENTITY brand \"Acme\">]><catalog>&brand;</catalog>",
		"const env = {readable: true};\n// only text\n" + strings.Repeat("# test 123! \n", 200),
		strings.Repeat("x", 2000) + "\n\n" + strings.Repeat("y", 46),
		"abc" + strings.Repeat(" ", 1024) + strings.Repeat("a;b\n", 260),
	}
	for _, n := range []int{2047, 2048, 2049, 65535, 65536, 65537, 131073, (1 << 20) + 5, (4 << 20) + 1} {
		x := "Tea %31 !! cafe, melon;\nflower pear "
		if n < 2050 {
			x = "q"
		}
		out = append(out, strings.Repeat(x, n/len(x)+1)[:n])
	}
	return out
}

// Digest of the public 256d row followed by the three 128d profile rows,
// captured before the consumer switch. The model session's selected window
// can have different source-length and entropy coordinates.
func TestPublicPayloadColumns(t *testing.T) {
	expected := [...]string{
		"8ce8ba8e726ee8925e6560d86ac35be1097691d1cfac888e6bd20e804ea9eb15",
		"8dc6091d901e61cbc295cef74b922b52ee184229d199db0720160c71fc51e62d",
		"1c61be36dbee702ee9629e70af74b0c29ea3d4c11419623bfbe1dccefafba502",
		"fcad8ff5788938ffb1f3c72ac248900162e0022b933aac027eb357154a8c3001",
		"8e80c20dec7d2c8aecd387130e4a5e27e0406a8e94d5e49370ddff59dc4769f6",
		"8796dee7884d32f5643f9de7149a7e05819d72bff30b7be05873c831a961d13a",
		"a7c4270214cbdeec6da18b95b7d190ea86644ab8acb06e6c50e0296a3f66c05c",
		"528a32c0133b401ed6362efd380359978ce341e59101c9f65eb9d635fbc7c7b0",
		"71916b25079c2cd4d1718178cb3ba22caef34619a98f5ccfc08dc73e71afe705",
		"286768b4f3dde524e67cbd170279bd075d0be063260dfa99ef60710fa9612e61",
		"d9fcbb6c7fd9b3497f7566157aace4c5caa6408c59762b81071fda9f8ba3d809",
		"2527e480a6497a8257c5229b38e3326550da3da5f9e114c623d3197e665feeff",
		"17552d6c77d792b643fe98672af4f60ba32ed709caa5ff6b2f1557749b526f2c",
		"4ba8c62304645f64946484e7841841abb29fd3dd88fdf91aaf0de174ea033e5b",
		"e4311c350686c75c9b398b281644f49551e44a85f412e30da306c182c29cefe2",
		"bfb4a9e86077e723bf00128d3d8cf9afffbefdd58a72de1d31a44510982f2b3e",
		"e8ba6dbf05dba0a54cf6e8f58f5d9833b8752444c4b863352439c53fc09ce87d",
		"c4f0a7577856bd9e04bfd0318cdcf049d0a58deef237a7124b3e48db1fcbe68f",
		"4ce71299c3f2fb696687eb2982cda2b26f06be673e0a7f956a40c13cdf379d74",
		"eecfe2002ab62d1bbbf51cdbd1b140197096b8fffe7984747a85432a78d24d7f",
		"102144f3df8a8987422c34302c5408d15ffa27cf50c22bfb02fc619952fd1d94",
		"90477ab592d303171622eecfcaa909e48d12a9e5df2ab4f585ff8834de4d3961",
		"eecfe2002ab62d1bbbf51cdbd1b140197096b8fffe7984747a85432a78d24d7f",
	}
	cases := entryFixtures()
	if len(cases) != len(expected) {
		t.Fatal("public reference cardinality")
	}
	raw := make([][]byte, len(cases)+1)
	for i, s := range cases {
		raw[i] = []byte(s)
	}
	raw[len(cases)] = []byte(cases[1])
	batch := sv.EmbedPayloadBatch(raw, make([]sv.PVec, 0, len(raw)))
	profiles := [...]sv.SensitivityProfile{sv.SensitivityBalanced, sv.SensitivityStrict, sv.SensitivityCodeAndDocSafe}
	var matrix [len(profiles)][]sv.PVec2x
	for j, p := range profiles {
		matrix[j] = sv.EmbedPayload2xBatchWithProfile(raw, p, make([]sv.PVec2x, 0, len(raw)))
	}
	for i, s := range cases {
		digest := sha256.New()
		add := func(q []float32) {
			var b [4]byte
			for _, f := range q {
				binary.LittleEndian.PutUint32(b[:], math.Float32bits(f))
				digest.Write(b[:])
			}
		}
		check := func(label string, a, b []float32) {
			for j := range a {
				if math.Float32bits(a[j]) != math.Float32bits(b[j]) {
					t.Fatalf("case %d %s dim %d", i, label, j)
				}
			}
		}
		low, mid, high := sv.EmbedPayload(raw[i]), sv.EmbedPayload2x(raw[i]), sv.EmbedPayload4x(raw[i])
		add(high[:])
		check("64", low[:], high[:])
		check("128", mid[:], high[:])
		check("batch 64", batch[i][:], high[:])
		x, y, z := sv.EmbedPayloadString(s), sv.EmbedPayload2xString(s), sv.EmbedPayload4xString(s)
		check("string 64", x[:], high[:])
		check("string 128", y[:], high[:])
		check("string 256", z[:], high[:])
		for j, p := range profiles {
			v := sv.EmbedPayloadWithProfile(raw[i], p)
			check("profile batch", matrix[j][i][:], v[:])
			if p == sv.SensitivityBalanced {
				check("balanced", mid[:], v[:])
			}
			add(v[:])
		}
		if fmt.Sprintf("%x", digest.Sum(nil)) != expected[i] {
			t.Errorf("case %d changed public projection", i)
		}
	}
	if batch[len(cases)] != batch[1] {
		t.Error("last input retained long document state")
	}
	for i := range profiles {
		if matrix[i][len(cases)] != matrix[i][1] {
			t.Errorf("stale profile %d", i)
		}
	}
}

func TestPayloadCommitAndAbstention(t *testing.T) {
	scratch := [sv.DimPVec4x]float32{}
	for i := range scratch {
		scratch[i] = 42
	}
	seen := scratch
	if sv.EmbedPayloadInto(scratch[:sv.DimPVec-1], []byte("label"), sv.SensitivityBalanced) == nil || scratch != seen {
		t.Fatal("bad size committed output")
	}
	for _, d := range []int{64, 128, 256} {
		for _, s := range []string{"", "section \n65 %25 茶", "12"} {
			b := []byte(s)
			raw := sv.EmbedPayload4x(b)
			if err := sv.EmbedPayloadInto(scratch[:d], b, sv.SensitivityBalanced); err != nil {
				t.Fatal(err)
			}
			if !sv.PayloadVectorAvailable(scratch[:d]) {
				t.Fatalf("missing %dd", d)
			}
			for i := 0; i < d; i++ {
				if math.Float32bits(scratch[i]) != math.Float32bits(raw[i]) {
					t.Fatalf("%dd dimension %d", d, i)
				}
			}
		}
	}
	m, e := sv.DefaultPayloadModel()
	if e != nil {
		t.Fatal(e)
	}
	var invalid sv.PVec4x
	for i := range invalid {
		invalid[i] = -1
	}
	if sv.PayloadVectorAvailable(invalid[:]) {
		t.Fatal("uncommitted marker looks complete")
	}
	present := sv.EmbedPayload2x([]byte("article-1"))
	missing := sv.PVec2x(invalid[:sv.DimPVec2x])
	batch := m.PredictFast2xBatch([]sv.PVec2x{missing, present, missing, missing, present, missing}, nil)
	for _, i := range []int{1, 4} {
		ref := m.PredictFast2x(present)
		if batch[i].Label != ref.Label || batch[i].Confidence != ref.Confidence || batch[i].Tier != ref.Tier {
			t.Fatal("abstention changed adjacent verdict")
		}
	}
	for _, v := range []sv.Prediction{
		m.Predict(sv.PVec(invalid[:64])),
		m.Predict2x(missing), m.Predict4x(invalid), m.PredictFastSlice(invalid[:]),
		batch[0], batch[2], batch[3], batch[5],
	} {
		if !v.IsOOD || v.Tier != sv.TierReview || v.Label != sv.ClassUnknownUnclassified || v.IsAttack || v.Confidence != 0 || v.EvaluatedDim != 0 {
			t.Fatal("inferred a missing vector")
		}
	}
}

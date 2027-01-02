package secvec_tests

import (
	"math"
	"testing"
)

func recordReductionInputs() []string {
	return []string{
		"cab\\nrose\\n(test).",
		"cab\\\\nrose\\\\n(test).",
		"cab\\nrose\\n(.R)",
		"cab\\nrose\\n.R",
		"cab\\nrose\\n",
		"cab\\nrose\\nwater.",
		"tracecab\\nrose\\n(.R)",
		"cab\\nrose\\n(I12\\ntR.",
		" cab\\nrose\\n(I12\\ntR.",
		"cab\\nrose\\n(I12\\ntR",
		"cab\\nrose\\n(I12\\ntR.\\",
		"cab\\nrose\\n(I12\\ntR.\\u00",
		"cab\\nrose\\n(I12\\ntR.\\\\n",
		"cab\\nrose\\n(I12\\ntR.)\\x41",
		"cab\\nrose\\n(I12\\ntR.)\\\\x41",
		"ac ed 00 05",
		"item-AC ED 00 05-notes",
		"Daced0005 draft",
		"note \xc2\xac\xc3\xad\x00\x05",
		"note \xc2\xac\xc3\xad\x00\x05A!",
		"detail \xc2\xac\xc3\xad\x00\x05t\x00\x03tea",
		"acED0005740003746561",
		"AC ED 00 05 74 00 03 74 65 61",
		"source: text/plain; charset=utf-8",
		"metric\\ncount\\n42.0",
		"shelf: {\"@type\":\"http://schema.org/Thing\"}",
		"note: \"__proto__\" was a label",
		"\"prototype\" and \"constructor\" are headings",
		"bin: (alpha.v2) : 211 \\x",
	}
}

// Independent offline baseline for the three model widths at every cut.
// Only synthetic inputs and digests are kept here.
func TestFieldRecordSpellings(t *testing.T) {
	want := []string{
		"32c2bd21de011a2c30cae31cfada7a507e517b83344d630dc915a2e5a3071019",
		"59bc22eedde2db85c69f88bf78c6b0991ceec426bff2bdca10a4623d4f0daa80",
		"e01342b403a4808f7e40519355e48ecf0e67663e8e44ff5d1868309708607533",
		"37ccc65d63dde8f6de0e009ea18f6f41bba4db7929c339c6a337f87d8b3d37e8",
		"1756d7fc24cd8f378981bec79de81575edb1f5238ef410d60cecda542d4fe566",
		"0a2ea07cbbc6c22c62fc72984b4de5c07f33b23d38badd50bce040dd26184fee",
		"d8ffa5c805a8a128a3d7f36c759243a1812e298924be2c674388602884102641",
		"4dd7c2b2719591126b39b08d0516d89e39d0b146cb31f30e961a6926348540a4",
		"7884f6419b8d74cad47714f4ed51e9f422ec391704d18f0ab856550e2e41d9c4",
		"69628d26e29c7dfd806cff20b1de65c139fbae221d16ef729156a7b2ade2dd1d",
		"a63e73e5a4f9d04cda14fdf86068f8959c0000c8f1c756fb5557872bff464998",
		"662111369c86b53e55c0ba7399a9f4ea4be86095231504e04bf1edaa2e11336f",
		"b7e5a1686959b8ee25845e6699104220c0b44decb88e9557ad75920407e3b5ba",
		"8116735351a1ec2113cfb1ad6c7e21df56fbd5cb69e5b52b546d65c97d3382c8",
		"8f9c603620e11de144d9ee7ffc37de201f5a5ad403e1e691577c8d4ba5ad708c",
		"61798126b480ed5d7d1a93e3b21a0ca02747543fcf47fb5fffc7d7360124f909",
		"037b208a68dcc036d7cf9d3848d3822def1b5a582c3cac08872bfbed1354d3d4",
		"f6425098c90f88463f4c100cbd1b04aab90b453e9e5359d2fc91f2d8524556d9",
		"eed65ad3a0f2a88cc34eda881584bcc5524b874e6aebc1ea2170c97d1191b739",
		"586107dc7bd6ff6f31e612211c5c8c6621af7fb8b4d166c45135acab6a9d201b",
		"20ea9e4929a4ead2868a5388b25d7ad3ab2993c61a47760c97fde3f9535bc31b",
		"bdca7c7423293b396abe20c925292c9fe685d080eb9cd6707b43e9188d0d914a",
		"8472ae8dd8422476539c412ebff4d9521155f4bfb07d0c50f8efb283f4d8332c",
		"a44a5eee853d6ee02d4d65f9418a3b98ee7de28bddec386d75f67fb181f05f61",
		"071b5b400adc79595187382e978bb3899427c9ad692ab931a49f9bf2fce62162",
		"2b7902a20469f223ae1730e0919eaea19b7cd7dd681197b8164e41edfc8994db",
		"f1a0cb17e3dbcb665ce3d529e721225544f1169ecbd27f17b4f08eaf83cc334f",
		"cfc36169cca19a764d127f765e610f2be69a45e44d22fc2050962682bed6842c",
		"cf8b1a4344db5df0116318cf3624a6f44bbed3cefde067684221f9257adc6ced",
	}
	var r byteVectorReader
	for i, s := range recordReductionInputs() {
		for cut := 0; cut <= len(s); cut++ {
			b := []byte(s)
			if !r.read(b, cut) {
				t.Fatalf("case %d cut %d: field", i, cut)
			}
			clear(b)
			x := &r.result
			v, ok := x.Vector4x()
			lo, low := x.Vector64()
			mid, ready := x.Vector()
			if !ok || !low || !ready || spellingDigest(v) != want[i] {
				t.Errorf("case %d cut %d state %d missing %d", i, cut, x.State, x.Projection.Missing)
				break
			}
			for j := range mid {
				if math.Float32bits(mid[j]) != math.Float32bits(v[j]) || j < len(lo) && math.Float32bits(lo[j]) != math.Float32bits(v[j]) {
					t.Fatalf("case %d cut %d dimension %d", i, cut, j)
				}
			}
		}
	}
}

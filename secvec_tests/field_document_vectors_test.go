package secvec_tests

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"strings"
	"testing"

	sv "github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
)

// Frozen in independent processes with SecVec 94ab1ff and Minirehs 1436989.
// Each pair hashes all 128 and 256 float32 coordinates respectively, in
// little-endian order. Both frozen backends produced the same digests.
func TestFieldDocumentVectors(t *testing.T) {
	const title = "春の庭 café"
	ascii := func(n int) string { return strings.Repeat("ab", (n+1)/2)[:n] }
	prose := func(n int) string { return title + ascii(n-len(title)) }
	paragraph := prose(511) + "\n\n" + prose(1023)
	run := strings.Repeat("a", 129) + "茶" + strings.Repeat("b", 1024)

	cases := []struct {
		name, text     string
		want2x, want4x string
	}{
		{"short_ascii", "Tea",
			"b1a8d8cd817654abd2344dafc0079e9f80f3bc3e761dfc29be2abde76f99976e",
			"6f3bcbc0a510cb85b80c8958d3d6ba55663a41759ac784654fd64b76b1d8c6e1"},
		{"short_utf8", title,
			"6d1dc5fe7c99fb6a24c47b3550ece28cc09bb6495cd0c79dc407ee5ca8263f0a",
			"2729dc5c13b0a61832d79e798e26f659c5f7ef48458fab0c04a1525753289993"},
		{"paragraph_1535", paragraph[:1535],
			"dd65ff2388886e73abc59cc4b15513543f3320000928d58e9d2d2e4ed70297ed",
			"fe0158ed04be0e6a15db224031dd4780bff956999ddac1d547f5c64806ec78b7"},
		{"paragraph_1536", paragraph,
			"b88c5e17673ab6452f880a4db5372183c2c91e5609270825c8af7ea32a2e6af2",
			"f20f90cdc9db1d7b3e8fdb6f228c17dab3aad82c4b3b5bf535d4a69a84f159ba"},
		{"paragraph_1537", paragraph + "x",
			"e6d42027167762a5b77091be5590409af27808527445d526bbecbe2769ba198f",
			"1c2be93e5c1c673af972b35dba2c484a5695731ca254ff699444aa2aa3d9b3f9"},
		{"paragraph_lf_511", prose(510) + "\n\n" + prose(1025),
			"b08e5e64ee01845ee50dc5496f72d969db0a74c4d467166ea70002612a4e2957",
			"40e87650229f90defd5a1776f198d49bbd92346a12e39efa69de84e774e43a6a"},
		{"paragraph_crlf_512", prose(510) + "\r\n\r\n" + prose(1023),
			"f291a7d71b045ac20f08faab14caff02762f4ba86a36737e87b77411292a3c1a",
			"f5c3acced775ee085737c3f4ba61ae02f08fa7eb442705d77bcdb67f73adc994"},
		{"plain_2047", prose(2047),
			"4c3d8063c39f64ad872f597641e11cffc8945a6627e8c312b928de44067f9bd6",
			"c980e7e6eb8f2a1d11c6ff877126c4bb6120b622b8dad2e602692ae9fe268172"},
		{"plain_2048", prose(2048),
			"db89f0df38b2cd82419f62725b91cdd634ff639e23ba89211f2b5b94d13e267d",
			"609003f8e6d82ef809e1f4525b62ad3ec7e29ffd6482032a8faf530d96b70d5b"},
		{"plain_2049", prose(2049),
			"978f65e529d0112d8b172fb2cdbb1423013fa2dbd3b40506d8eaaff2aea5656c",
			"28f5b4057e2f521cd70395408b1d9acfb1b4b32e58994aa7bd0c832eb175f883"},
		{"newline_2048", prose(2047) + "\n茶",
			"e8639e2af1ea29eddca7cd33abd09076fe2cfeb50da9826cfb9c68adbada4da8",
			"c8e5ff62c1f34ab3692488626852fcae369657e899d75e5e2d461886841e814a"},
		{"semicolon_2048", prose(2047) + ";茶",
			"9d39d11688ed5018cace3c515d7b05a6ee9e8f6447a8fe87b7f502303a9f87da",
			"bae30f2dfe08dca5ac38c1bae56eceb276e533a7ae3fd7b53206047852963bef"},
		{"semicolon_2049", prose(2048) + ";茶",
			"9eb684a6dd532271f75f2fecfb71ef89a52d332b49cdcabb9a61f831f66d305e",
			"109cb3f412138951fdd081ed0d7ab6faa49d023a00ae1231b9a1e3926e272a65"},
		{"wide_punctuation", prose(2048) + "；茶，桜。",
			"42c78f0d86be59def6a97f7237368eeeeb7eaba5d1273c34169ea5787c158d75",
			"c84203e1e251365179713cc0da3678daa6f20c279f796bf6ef8c58fa5ef2c5b6"},
		{"close_comma", "(" + prose(2046) + "), tea",
			"9c26e7247a751814c7023e4c312b6c62ee1c37eae84a1feda6cfb4147ba9e519",
			"5db84ba4d83486dd198aa15f936cffb2e1ef649ebfd0587e8f1d38501a3859a2"},
		{"deep_2559", "(((" + prose(2555) + "; tea)))",
			"bc6a74855f20b8926853eaea58b497aba1973f0058645e2c454b943f92930b62",
			"9e037917279e0a955182bbc4e794a5dd4ec0717d3cfc5d53443e03d49b56b326"},
		{"deep_2560", "(((" + prose(2556) + "; tea)))",
			"6be6e1e5466112b123fa84e0ce3ef22c060f716757313e0f6a0f45a32e65ec01",
			"07f5fd7dd2ded674142fff88b206af7cf18ce01a0b5ab7a9b86c276afdb81f34"},
		{"space_2866", prose(2865) + " tea",
			"f2119006f1aa4a65675d1657ac175e6e8198a339089420f54ae6527fb5b08a76",
			"760f3e832af08c74a45a73776d79bac2a461507d66538793995b5e4a3463c3c3"},
		{"space_2867", prose(2866) + " tea",
			"a4f3da22fcd425755e4a1f3d2dfa1c236cbc3476f5e32ab69bc8e2b898b0199d",
			"1541eb58a83195726009aa63e8afde6a3a79daed713fe6426456cd96cca6bd67"},
		{"comma_2867", prose(2866) + ", tea",
			"0d68fed447812e670e8c6af3d3aec6d14a81a6d2ebb724603de5683314a7a3db",
			"699d1e6269732f2260562cf41bc667db447bd2e4ca539a7b154bc82e40a37393"},
		{"quoted", prose(2046) + " \"a; 茶\"",
			"7832ea444079049e27427e27db6f1966e580298914aa36ad670cd3f76c77eeba",
			"1387709bfe6f750a3d9a08aaeae906fcbfe940c1e83b9a21b57e902d62ecac34"},
		{"escaped_quote", prose(2046) + " \"a\\\"; 茶\"",
			"3e56a73dd4607dff618a29373a7ba6ad192e1cbd02eef38f96dc9b8d9d9dacab",
			"0b6705ebdcfc7a1d60141fec0fe52f1a18e4cf36b9e031c36bd3f9e39cb5cc03"},
		{"quoted_lf_1536", "\"" + prose(510) + "\n\n" + prose(1023),
			"83789aae154e529bc552469bbe0fe00d937a5c70acb8439b16e260ca8885425a",
			"c6ca1305dc02a1edb424463a8e24f148a1c003f7d2a9989193f9749c2b3b70ae"},
		{"quoted_lf_1537", "\"" + prose(510) + "\n\n" + prose(1024),
			"d89debdd8e5ff30583214e0b22873445b30d9a80aa0ffca4ea1ffbbd71f72cbf",
			"111a022c0295b8cafa6f838ebe0d2c29925840961fb25da2c9126215e7ba7d58"},
		{"contraction", prose(2045) + " don't; stop",
			"fa9bb6206647c33ecd2fba98323c4ba6bbdc6e4ba2b69111f9f62fdf88e5a497",
			"fc28cbf596e61e04fd00a4899a25e2a3e60e845e3d3bb161c7ec408e28fb3e61"},
		{"fence", "春\n~~~\n茶\n~~~\nété",
			"f321add71c6d0f8ab6a3a77885f7d6b0bfa627a0386acd28e5b871955ff052b0",
			"74020f69b18bea97a74ed50e15030df67093b480e86e0046455c3f4b0587b355"},
		{"pre_inline", "<pre>café</pre>春",
			"690ca60514d5548aa2b6c480e8f2f318f6265e3f3c858f46786249d3c6128ad8",
			"f850e5fc9404de654091e9731b8f449042a01b34c5046dd4f69fc9cbaf75a3db"},
		{"pre_own_line", "<pre>café\n</pre>春",
			"7c4a9e0801da3a245cd584a15580e82795e974ecbf6091d813ae2a5c6785e479",
			"f01d644600435a05be4afc676a4468e34ca76d262acfaba3eb2e7f6d64b69604"},
		{"plain_4095", prose(4095),
			"4b5737646f3a67ecb0268031f0e7d97f3f57d2b4f823a00c6cbcb6eeef3ca6b5",
			"b5e1debe096648291d2085ef97090785d73c0f13bdfc697df1f3e0b84a660ec6"},
		{"plain_4096", prose(4096),
			"506b76c23aa0809405f66d4cc6f33d151c8779524aef1fc77e033b86845bc0aa",
			"8a3fd3929404d1889e33ffe6e707ea277fd2109096b1fba701c5d61727bdf261"},
		{"plain_4097", prose(4097),
			"f6fe57bb225c66b254a9fa2f54d1442515f1689d269dd24573d856a889e5774c",
			"5fa61cb37375725d0b7c9c9d3879d9671a2d559299e1fbfe3966e0bb14a8f58b"},
		{"eof_4096", prose(3999) + "." + ascii(96),
			"b267dd0a6255bc716fa54df932728c252bd3b78b32c6def951b93959e4ce24ac",
			"41335429f39f62225197aff4073e51c7cbe19279d94b55e0b015abb17acb7de0"},
		{"back_96", prose(3999) + "." + ascii(96) + "x",
			"f6fe57bb225c66b254a9fa2f54d1442515f1689d269dd24573d856a889e5774c",
			"da9dbd559fbb00a50aaf20987967934082cffef0fc2d4efd1f0dc4cd216c766a"},
		{"back_97", prose(3998) + "." + ascii(98),
			"f6fe57bb225c66b254a9fa2f54d1442515f1689d269dd24573d856a889e5774c",
			"2d3670d9313064fd4cad10fc9a19883b25a687c2a638acaab516be3f657b1bc5"},
		{"rune_end", prose(4093) + "茶x",
			"f6fe57bb225c66b254a9fa2f54d1442515f1689d269dd24573d856a889e5774c",
			"e3d73d69cd5a8cd4208088545a53b5563a61ae6831192c794f75dd28512bcbce"},
		{"rune_inside", prose(4095) + "茶",
			"f6fe57bb225c66b254a9fa2f54d1442515f1689d269dd24573d856a889e5774c",
			"e8fbe3c4771690b86a63ca342a0eaf35a78f2ba3d35012c728f3ea542e189dda"},
		{"emoji_inside", prose(4094) + "🐢",
			"f6fe57bb225c66b254a9fa2f54d1442515f1689d269dd24573d856a889e5774c",
			"515265264aea52d8111fa172fd885333701b615c26bc7c5ebd5fe826a3c6b400"},
		{"repeat_2047", run + prose(891),
			"c80f88bf41290b226262b9c7aaecd2b77ece8821a04ef57fdee4b80b904f9250",
			"a0067d0a0d8bef45e3271c3e6f7294b6ae6de41f9b999e403dd9daeeaa5ee805"},
		{"repeat_2048", run + prose(892),
			"782536f8ee36d424f332516e60a54a2f13d682d573fb55d2ab7d9c25638de66a",
			"1b812758db1fb7c804224fa9a9917f39122a577d214688cdabad88503409becb"},
		{"short_after_long", "Tea",
			"b1a8d8cd817654abd2344dafc0079e9f80f3bc3e761dfc29be2abde76f99976e",
			"6f3bcbc0a510cb85b80c8958d3d6ba55663a41759ac784654fd64b76b1d8c6e1"},
	}

	// Reuse the same session across lengths and chunkings. Read snapshots
	// after later documents have overwritten the workspace.
	var session sv.FieldSession
	for _, mode := range []string{"whole", "edges", "byte"} {
		t.Run(mode, func(t *testing.T) {
			results := make([]sv.FieldResult, len(cases))
			for i, tc := range cases {
				data := []byte(tc.text)
				calls := 0
				err := session.Reset(plans.FlowPayload, 17, func(r sv.FieldResult) {
					results[i] = r
					calls++
				})
				if err != nil {
					t.Fatalf("%s: reset: %v", tc.name, err)
				}
				pos := 0
				feed := func(end int) {
					final := end == len(data)
					n, err := session.Feed(data[pos:end], final)
					clear(data[pos:end])
					if err != nil || n != end-pos {
						t.Fatalf("%s: feed [%d,%d) consumed %d, err=%v", tc.name, pos, end, n, err)
					}
					if !final && calls != 0 {
						t.Fatalf("%s: committed before EOF at %d", tc.name, end)
					}
					pos = end
				}
				switch mode {
				case "edges":
					// Split inside UTF-8, across line breaks, around candidate
					// cuts and at the exact hard limit with a following byte.
					for _, cut := range [...]int{
						1, 2, 14, 130, 131, 510, 511, 512, 513, 514,
						1535, 1536, 1537, 2047, 2048, 2049, 2050, 2051,
						2559, 2560, 2866, 2867, 3999, 4000, 4094, 4095, 4096,
					} {
						if cut >= len(data) {
							break
						}
						feed(cut)
					}
				case "byte":
					for pos+1 < len(data) {
						feed(pos + 1)
					}
				}
				feed(len(data))
				if calls != 1 {
					t.Errorf("%s: got %d fields, want one", tc.name, calls)
				}
			}
			for i, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					r := &results[i]
					v2, ready2 := r.Vector()
					v4, ready4 := r.Vector4x()
					if !ready2 || !ready4 {
						t.Errorf("bytes=%d state=%d Vector ready=%t Vector4x ready=%t, want both", len(tc.text), r.State, ready2, ready4)
					}
					if ready2 {
						if got := documentVectorSHA256(v2[:]); got != tc.want2x {
							t.Errorf("Vector SHA-256 %s, want %s", got, tc.want2x)
						}
					}
					if ready4 {
						if got := documentVectorSHA256(v4[:]); got != tc.want4x {
							t.Errorf("Vector4x SHA-256 %s, want %s", got, tc.want4x)
						}
					}
				})
			}
		})
	}
}

func documentVectorSHA256(v []float32) string {
	data := make([]byte, 0, 4*len(v))
	for _, x := range v {
		data = binary.LittleEndian.AppendUint32(data, math.Float32bits(x))
	}
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

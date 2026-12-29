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

// n is a byte count. The lookahead rows share an n-byte prefix up to
// the end of the name, then disclose a space or an identifier continuation.
func fieldActionInput(kind string, n int) string {
	fill := func(k int) string {
		const line = "north garden tea Room 7 at noon. "
		return strings.Repeat(line, k/len(line)+1)[:k]
	}
	switch kind {
	case "text":
		const head, tail = "Tea 茶 ", " done."
		return head + fill(n-len(head)-len(tail)) + tail
	case "code":
		const head, stmt, tail = "let sum = 0;\n", "sum += day;\n", "return sum;"
		k := n - len(head) - len(tail)
		return head + strings.Repeat(stmt, k/len(stmt)) + strings.Repeat(" ", k%len(stmt)) + tail
	case "log":
		const line, head, tail = "09:40 INFO synced 3 rows\r\n", "09:41 INFO ", " ok\r\n"
		k := n - len(head) - len(tail)
		return strings.Repeat(line, k/len(line)) + head + fill(k%len(line)) + tail
	case "space", "plus", "percent", "upper-hex", "lower-hex":
		// Keep the last escape at EOF. These are Payload spellings,
		// so a form decoder cannot decide how to handle the plus sign.
		end := map[string]string{
			"space": " ", "plus": "+", "percent": "%20",
			"upper-hex": "%2B", "lower-hex": "%2b",
		}[kind]
		return fill(n-len(end)-3) + "tea" + end
	case "call", "mixed-call", "longer-name":
		head, tail := " fetch", " (page)"
		if kind == "mixed-call" {
			head = " FeTcH"
		}
		if kind == "longer-name" {
			tail = "X(page)"
		}
		return fill(n-len(head)) + head + tail
	default:
		// Short controls also exercise a fresh terminal after a long field.
		return kind
	}
}

// Each digest covers every coordinate in order, including signed zero.
// The standalone 2x and 4x outputs were frozen in separate Go processes
// from this test using SecVec 94ab1ff and Minirehs 1436989, Go 1.26.1.
// CGO_ENABLED=0 and 1 produced identical little-endian float32 bits.
func TestFieldActionVectors(t *testing.T) {
	digest := func(v []float32) string {
		var bits [256 * 4]byte
		for i, x := range v {
			binary.LittleEndian.PutUint32(bits[4*i:], math.Float32bits(x))
		}
		return fmt.Sprintf("%x", sha256.Sum256(bits[:4*len(v)]))
	}
	type pair struct{ two, four string }
	readout := func(f *sv.FieldResult) pair {
		got := pair{"unavailable", "unavailable"}
		if v, ok := f.Vector(); ok {
			got.two = digest(v[:])
		}
		if v, ok := f.Vector4x(); ok {
			got.four = digest(v[:])
		}
		return got
	}

	// All rows deliberately share a session. Revoke every consumed chunk
	// before sending the next one, including the chunk before an empty EOF.
	var s sv.FieldSession
	read := func(t *testing.T, input string, n int, mode string) sv.FieldResult {
		t.Helper()
		const base = 37
		var row sv.FieldResult
		rows := 0
		if err := s.Reset(plans.FlowPayload, base, func(f sv.FieldResult) {
			row = f
			rows++
		}); err != nil {
			t.Fatalf("%s Reset: %v", mode, err)
		}
		buf := []byte(input)
		pos := 0
		feed := func(end int, final bool) {
			t.Helper()
			chunk := buf[pos:end:end]
			used, err := s.Feed(chunk, final)
			clear(chunk)
			if err != nil || used != len(chunk) {
				t.Fatalf("%s [%d,%d) final=%t consumed=%d err=%v", mode, pos, end, final, used, err)
			}
			pos = end
		}
		switch mode {
		case "whole":
			feed(len(buf), true)
		case "boundary":
			feed(n-2, false)
			feed(n-1, false)
			feed(n, false)
			feed(len(buf), true)
		case "bytewise":
			for pos < len(buf) {
				feed(pos+1, pos+1 == len(buf))
			}
		}
		if rows != 1 || row.Facts.RawStart != base || row.Facts.RawEnd != base+len(buf) {
			t.Fatalf("%s delivered %d fields, span [%d,%d), want one at [%d,%d)", mode, rows, row.Facts.RawStart, row.Facts.RawEnd, base, base+len(buf))
		}
		return row
	}

	cases := []struct {
		kind      string
		n         int
		two, four string
	}{
		{"text", 32, "ce42856b120dcdbfa72ff18cd13cbca8a8090b5299176dd4fdb6a3d4a2e4bf00", "238538e0438baf8031bb6d67cc00559af6229996bb676bf4b699ab8730a027c0"},
		{"code", 32, "478cd6044283c7b49822564ec94576ae49d4fe8958b4de05aadb858e61d3cca7", "dad556447e740fa70bb968cf0eb01a4c285a6c25848a46975991475fde661cc4"},
		{"log", 32, "3762cd3e5ec3098ca994c80a158fbcd06c57930f6f598b5c9508ce316a0e5068", "118d59d8ba3e1c1c03e17f9d1103a90dc5f4829a1dd8330dacac17fc0ab6d7e1"},
		{"space", 32, "8eb5a2417300b27de3b2f6791c748d798af92a3fe6eae4c066420ca11c0aee49", "baa237ca927cf2e0e0d5bdeea2e887c66315e1e8f7fff4b503538275976033e9"},
		{"plus", 32, "689238b82a4ae053376721aa9b6444d65761abcfdac6239598933921841acc7f", "13c945c88658f060a9c733284b30f135ea446c0c29c633d703d2661ceb1416aa"},
		{"percent", 32, "2d561805c0b97c14254c9452853a004f54165e4ccfaa3d0aa3400a290a5ccaed", "17e6f33176cc48c6769f2a470b90877ebd027a5b4817d38b2f8cbe06b52ee1ea"},
		{"upper-hex", 32, "09aa68eea6fc2461c3ef504f039ba3c47e4c5fbba2fd28acedf6aed12660e18c", "d1c81bf66daa2e44c0035957283997fc9821c917491e961c42c4594fc0716c6f"},
		{"lower-hex", 32, "09aa68eea6fc2461c3ef504f039ba3c47e4c5fbba2fd28acedf6aed12660e18c", "d1c81bf66daa2e44c0035957283997fc9821c917491e961c42c4594fc0716c6f"},
		{"call", 32, "8a892bf346649e549317e5fabee6be145f3d42bbedcab1ed97c11f8a4adeed5d", "e0186f138603357bba72070690b4a1e004ee54fd012693393ab1dc458b2b7155"},
		{"mixed-call", 32, "fc489a9b185e035dc006f77f2c7861cc6e6c085d73661abf6dd2633715ba0bda", "3ed89ed0345fa8ec9211c4d06569fb753cacca8f5c6a618b4d72f418e554ae15"},
		{"longer-name", 32, "fac61cf12ef5756bdc814fd912cc4a9e3bb792e7bc0ae10b9d17223d582e9058", "939bce884b64e2d3852c2e5a4307e75532ff1ccad35ad84acc988ce61703082a"},
		{"text", 67, "8619e1de1fbc5fd69f3d559ee8b132b38f2138c8b0680c6fa77206d4efb0c612", "31099e5eb81451aaba673f5b4f3bcf788cde7ca42be4e28fda3621a042f25c5a"},
		{"code", 67, "27df0d04be30a4c7e791212a84fce7d13757f0771cc672e4f48c67a81c162d8b", "01be49265b6a009fd84ec41d019e4ad85ada39b8a81d82d3c45b72e134f3a402"},
		{"log", 67, "7a7fbbf21d47f79fded445eb5fe3cf8f74cd25c83529c0ab73abefee7557dea1", "cce1c859f34e628663eb9a8585290bcba9110a30ab1da9c95f000e5a21049774"},
		{"space", 67, "d7af4671d46d0a002fc001111d75910719e2c03795df2d406ebccef551ca9fd4", "8ec435c2c0de19108707a12edf8d01223c0248982c673dd2ab77519b340cd3d9"},
		{"plus", 67, "9f154c4cd6346d8338be40b132e17fdcfc0425ea21ce24333aabf3d1ace36929", "abbdedda038e6080e4ad41e74c27219db762bf14bdcea8f3e8dce54f6a532dcc"},
		{"percent", 67, "e5d3d0993f37bafe701d7d5ef0488f70310d5b5aab3ea1a5e96bbf1ccbe9a7ec", "79134536dc078c3b07df0f06eb7fdbd3403cfa93252f114b7624d0abc96ad2e9"},
		{"upper-hex", 67, "e10fce32452558df662749f035b0abc3044d245c64abaf2cf0d055b2102aa780", "0879e8220a13122a6b4c6a18b7c6eff0b60af7464810797b9d0ddee5630a5c05"},
		{"lower-hex", 67, "e10fce32452558df662749f035b0abc3044d245c64abaf2cf0d055b2102aa780", "0879e8220a13122a6b4c6a18b7c6eff0b60af7464810797b9d0ddee5630a5c05"},
		{"call", 67, "8b59042a8ba09532844352e1f3a13e4497422dfb27c68d0b9fb3c79c18d60525", "b1f9b3e28c8085d5f468ca082515e79d0ed6c4d4471a7945740e3b8e3d30f57a"},
		{"mixed-call", 67, "fd0412892f6709fe3c6c3e6ddbd4e0f29574c35b12006bd4f4269d26e022661f", "dba30b7bdd7e7f314881c0ee7b29b7016067d0d919de9eedef0545ec50273ab0"},
		{"longer-name", 67, "19d3167ba499c8d64f8b409ef5d333bffcc012e8f214ec7ce3ad9b3bbd402fca", "0d1cce068f71eac4c25db619ae3a456350fb4d8f287d342be286df900f2bc5fb"},
		{"text", 160, "9370dc9152685bf85a53c896bf9775d411f5889e525b1d365c3c9f591a69aa9d", "0890556cf83efdb7ebb568253b539b2c2150a390195c5896ca55d929d50228df"},
		{"code", 160, "9c7f4e38c82380175bd1b323600ac2b0cc21d2d1dfcaf6f002c8955d9e0f0d54", "72d92f800b156ec77b7a6f6ad157e0b9a25c3f33655f5d8c5e15011f21fd01ed"},
		{"log", 160, "ed98b134ac2396e0d470f19b9949f1b6976d5934b6d2fb3863529cdfdfdcb898", "43fb6df85b66b2fa99176bbd1d63c3c03c8f854cc89259f40e4ee9b61f7cd3f5"},
		{"space", 160, "2393c617c2155306e795568a8939b789dc53ce0be312e72421de51acac6caa39", "cecf85de3202efb7a881454633eb82d867c869e22adec1aba3984e2fa2b3c521"},
		{"plus", 160, "670452230c5b7466857be64b74b5e290c80141495cdc9031a497e90d0480c5e8", "20c153c45f2569753e6fb8129fb510a6fdd0fb1912c08f3a12ebd5d6fa56a425"},
		{"percent", 160, "0c9a67aa87eb922355279448d359af386a6b15188babce7e371243a825cfa033", "df49cf82d3d5fe69dad91dcfe0e1784c714e0ef5e1010c3cc68956ebd2a530cd"},
		{"upper-hex", 160, "9c2d40ae5ddf3a855e427c487750a7a7d57361bb39871ba9794f4201fd32b9b2", "15f525027cdba00e489017b3242789f1dcf30d8ffcc1aff696f3aaaae596ca86"},
		{"lower-hex", 160, "9c2d40ae5ddf3a855e427c487750a7a7d57361bb39871ba9794f4201fd32b9b2", "15f525027cdba00e489017b3242789f1dcf30d8ffcc1aff696f3aaaae596ca86"},
		{"call", 160, "f49f14a05472f629c0f84e7ac71206fd4cb4c8c6f9c13745341ad73115ee466e", "99e82bb68aa1c687077a3310e5c9c55c112608e75d8cabff978cc12724cd767e"},
		{"mixed-call", 160, "a477b131071b0340cf054e95384c72c56573f11cd7beb0b57463714b3c41389d", "1948a5deb08baeec4cf641a7bb17e9047effa12c22af4581a2771dfbf3d85642"},
		{"longer-name", 160, "093139c5290ee3fec35d6a4e44b3724726c885ea59606205967c8d1cdc05fcb6", "26948b75e2844a155cb02dc95e279a984f74f80072752eb17774df41b649b363"},
		{"text", 384, "7de9630a8108ecb96088a7eb49905a183da50acb03c56504803daf69dcaa909c", "009d3001cd1336859713e1689d07364941d0a36e1055246aa0d534ac0597ae52"},
		{"code", 384, "8b2661e9db983cc6f7fe6dcfbeedfae60d5eeb7c3df856c1dddbcacaa1b5e0f3", "cadd7efacd76e14bd6645da8a7330fbbb6acee7c10d745f33ab99b6f187035dc"},
		{"log", 384, "9c863b30be65d9b321b67f125371fe271622293e8212c584a01a61f4164a0388", "b10d6ef2225cd4cb70386cd38ae7a46494704cd992ab148ace1897d6545dd6bf"},
		{"space", 384, "ef0c8f2f813d902aa19fcfd823fc01b72294eb286e86c0506355c961242cbfe2", "18148671fd81bcec2d0ddbe5d9407ac18e9061eb072f33ebb6ca41a54c9805da"},
		{"plus", 384, "063e3f8b5fc5a0843f8c7cdb3b02f3edaf96e8ddd51c833f36ecedc130db7295", "bb06ffb5451ff61e1a04a9aa740cd02bac9317dee84703dbe49da03603ab6c31"},
		{"percent", 384, "eb4686c8ff3cbaf74828bcd4288f147e3cf762d79568dcab2426bf647725af73", "3b841ab362a3af927f93da3f8d5f86b6b8591a0d801397da746a7dd43c93eeb7"},
		{"upper-hex", 384, "f5993b22daa8e1923de81e2b27f8a559affe3660c5ae02b7025636e7c09c263e", "ce84058f8df2498d2e8278cb986fb17ca62b6c272c6a993e685c24268385802c"},
		{"lower-hex", 384, "f5993b22daa8e1923de81e2b27f8a559affe3660c5ae02b7025636e7c09c263e", "ce84058f8df2498d2e8278cb986fb17ca62b6c272c6a993e685c24268385802c"},
		{"call", 384, "66038e2558f9c177e81edf8efb1cd910a4a64aaffe84a628f9a588ea275ceb2d", "d3463d48974165b396c21acb8839661171ccad5df9ebc8e3ed85232a8e6dad12"},
		{"mixed-call", 384, "a20500f8375875bcbe80fc60ec7c11e216a91b6f3d5948449ee77263d54ce2d6", "8e166d4b92019d6ad1ee0933c0d4055a05ad4d85bacd7def1f796e99a4ec8c6a"},
		{"longer-name", 384, "20bbb18f3b37ded632da58c9d40ff9e53c1a4fb6bb8d4e14539f351fe906ff81", "c2cd3296d3ced0372013b08792d6fbd9821e32b8f29d4dbcd7e0bbe05f57a200"},
		{"text", 511, "b02e2b94ae918f9be8169c56029ca74a4d77f9b595c395cc8e28550caa1934a4", "68728c47e95b8edfa0af78012d2a209b9a8f82144f7d94b05f5f02283d05eefc"},
		{"code", 511, "cc7ab0b5fe0f0c0b3d009ef0971f8c94b3d6fdea7c6e1636a91119132bf43414", "d0eadfb08aec2b59543a06e1aa7e3c21db81b057015a58aadbeeedc5d4c6e9d0"},
		{"log", 511, "7ed3d560b96b8899fbe55e05287d362bed166086ce812ae93c1659e384fc1389", "60b767f7073bb20d4dff3c46d34f822750ed72651b5c4c4e639b1441e0ce0b76"},
		{"space", 511, "97f587ee31f06b9594e6e3a663f570fcc35302084df064633abeda2b987aeaaf", "442eaa9e120a9769298916ce519c36b9396f215a52e1adbc8122abe7ac06fa79"},
		{"plus", 511, "44ebacb81583de0a69995f372561c81deec2e520f7e19e0a253e701ecd685c26", "e2243cc968c5192cda7e56245190631fd625ca69932f46b675e091f5a5ca4d30"},
		{"percent", 511, "28c93bc93e8114508fe98e5ef16ad767f299ca197243555077e2ce9377df2a57", "cd3ff1ab11b55daeba8d36f548dcbf581f5c9f623cc2a4c2a0818fe3d43a2652"},
		{"upper-hex", 511, "1babb107f45fc1554560ade47ad8c11f20c693cd63122fd122e36f249e682eef", "3d87b3947519fe002f1b36a8d75ac5f79588f2a8057a44f67adc206f2aa92652"},
		{"lower-hex", 511, "1babb107f45fc1554560ade47ad8c11f20c693cd63122fd122e36f249e682eef", "3d87b3947519fe002f1b36a8d75ac5f79588f2a8057a44f67adc206f2aa92652"},
		{"call", 511, "49e286da694fb6a5dac4458ad533ebead0a82ef4f4d043d9cd9e0dd75084b9a3", "3218a37d4c17ee14b4df155f40f5f6a02917b5dafc4b0b01c3e17683a788eb04"},
		{"mixed-call", 511, "4c75c180c8a5a6dfe2c6fd5497558e31111a60569c4ce0a291ad07cd8a72abef", "30f1a5ffda065c56290aa17c88740ea1955c7628d9b43bf5ed389351e33f978b"},
		{"longer-name", 511, "c4a379ed3eb1713e5a3c6398d6b09da1811dcdd2ba6009e83a540d38e4c518db", "a1ea2da1c1dcf13b24a41d2e1e86a1d12aec2a3ac75e30fe64cc2c86588d8f4f"},
		{"text", 512, "f836dc15c095534eddfe5620835de4b110bf147d2e2530761b7841f209068a86", "61f6f21f60d6cd8a1bb8f53e7759e73408ac0a9bd5e0d00025653b9c7022ee9a"},
		{"code", 512, "0f68f8e538bdfe87489616ba8a8725bf03d8ab24a67e1d6f1be357df184517c7", "7f5e730239eb60b1cc029edc56e6eaf519f0f5f1a18808e335ea0f33b4e2963d"},
		{"log", 512, "78fd48d106ebb5a3eb90f28fc9779af22ceb00d43cf57398c391130e9a2d1569", "9ba9ef67b9ef68b9ab889e37362e0d9b6647483f01522c48e9a921742ad39921"},
		{"space", 512, "f69a88e11a54f21c5672080fcca8deec07e3aea793856ab2e74746042753b3d7", "5ee5c218a9bd04cd6e3675c6dde2ffcf0fb3535e76d306c5f87b1beeea002758"},
		{"plus", 512, "cd95fefc75a0a75184f85b73cc9f9b5482627d78892c33d7dcd11383408f612d", "d9cdad44e3ed0efa3298de684bb09007c0cbf852b9279f86f1cc0ed67054fa61"},
		{"percent", 512, "ae30415a0ee7f4969acc088d393ee9dbd660a272c4dc9ca59e5f903838db3a72", "e6d4ea63b545e1e83bbf39713e459684fb5d0e81167426ef76589e4cb2881949"},
		{"upper-hex", 512, "f83fd8f3a1c25af7ff3722e4176af80fdfc25786f8702751a9e87a7fe0aea833", "e99e5f9d034999c90092af94736721956113100ac169d93d2b919ae5c7f78daa"},
		{"lower-hex", 512, "f83fd8f3a1c25af7ff3722e4176af80fdfc25786f8702751a9e87a7fe0aea833", "e99e5f9d034999c90092af94736721956113100ac169d93d2b919ae5c7f78daa"},
		{"call", 512, "b4299e5cc7adb027cf5e9a3765bb05ce5b9227e63c5769c56a3ccd3207204587", "4ee5bbb52b4ddd5d3c2f502783def6ba8cb5e5b0297d47cf6279437ed64a6e40"},
		{"mixed-call", 512, "51e2034f42c29c96a87207655007350cc06fbef8c9329ec853fb621d25d7b7ec", "78a262c0f3a5c7b4ed075e1572f764eb1e81fb502039354a41afa946146de06b"},
		{"longer-name", 512, "102b59847896b626d72be179b5528ff7ea56bffdba0d17f34b55ac626bc68ddd", "adf5001b8a4b206ee40c6ff1706da763705b53c64378f464d5f35c954aa75962"},
		{"text", 513, "48239ebfc9b66b75c7abfaa767c443466588bb69adb80b3c0733f8d7b222a9bc", "5480d51d5416f3f52d1a1da7d0467d9b118f603525741f172776d3099a2f211b"},
		{"code", 513, "22277fc1792731e699a329489621a600a4bae610a10f04c43819d13ba6ad76e6", "b9a01733d082bd4839b4bd6ca74126805be3d7b7b5c0305705f1243e59a128cf"},
		{"log", 513, "acd8ea5b06ab7ad6d59071a2ba83251f8f856e2039fd7fdc4460cdc307c000b9", "2b880e465fc1092b9971a31b055eee223cff64f1600aac35eda71f53f669bd2f"},
		{"space", 513, "1fa455b3f9716e40ecc7b1e747fb8d0e8e6d009f0c13f5779f931d8d01594156", "f9876cd16b4798ee25fe68048c0c61bc536992da4f8f84c29b5eb0c94e51d787"},
		{"plus", 513, "326dacfa390d07a4591e211c7b703e32e4ac083b7f3171d016b635c35410e3ba", "faafd0d61d79b2403b4d50c4eb3d18b49661cb397eb8930459c61f1c9c23bbd2"},
		{"percent", 513, "476d3536390855e588f83cd8650b72029f8b5653da05a5f922c8bb3bb50cd47f", "de84e173f8ac5c80624639b20b52046e5620c07f9d169e6f9e0a3a5414cd0f37"},
		{"upper-hex", 513, "9f8c937166ae63f79828fba78b785c1b1c2b5e5836423aa493d323b0bc16dd34", "ad14dafed30f34f31c4a1043c7eafeb57d23b187050c845164bb153ef6c7ea51"},
		{"lower-hex", 513, "9f8c937166ae63f79828fba78b785c1b1c2b5e5836423aa493d323b0bc16dd34", "ad14dafed30f34f31c4a1043c7eafeb57d23b187050c845164bb153ef6c7ea51"},
		{"call", 513, "b86f5f2349f8bbdc9d201c8c20b67765d41696d499a1b2837ddf3c00e5c4456a", "8f29baab6edc7e91ba9f01ee0d6debf8351f9075aa2e31daeb7cac7acf72b116"},
		{"mixed-call", 513, "22036779443dd20697710837b9abfd9c6e70da47a5896870044238f584bdef1f", "860be2ea8dd1a4e1ce4281994bdb9d18b80cc13d4af79e2d3e8b45f9c508dcfb"},
		{"longer-name", 513, "a3c38d693dff9d1054a1465b33f9729fcd9fef47b2f765fc6525d539bb151bd8", "e16fcfa1294adac29943da6792b6de8f695ffb305eb52853a2880cd28bee4582"},
		{"text", 640, "7c660d175c0762a99d5b668b5cd5654ab19eb2e726e232db807feeb8158a7b32", "b2fa5512df09435e886475e67a3ff632811ad11ab325ea6131576c195e0df310"},
		{"code", 640, "2f2f619e5082531b0b14b375246b7011f7bdc99604307185f29d9c3e6adc8ea2", "f4193741182adb34168cb9aeaf21fe8e2b5f29310d0ef2fd35f6a48f5016e55b"},
		{"log", 640, "9cfdba696ab88d346d1347a4ffc4dbdadd9ac84672d738732b7a4ca7952da979", "7c60cf2d7e074ab6122c89724cded5606c45621cb5115ede4859f9e20e0db9bc"},
		{"space", 640, "deb16207cbb7c6700c035b5eac23fbf7dc4e3010b40260bb3912cbb3570dd4d0", "3a38375416adba4c3d54082b52ae7e91fff1857e6ea03fc7b6ce8091fbc85eca"},
		{"plus", 640, "227ce0c7d7ad6c50ac9f3216ea9884aa9bcdc35ddda5089593e62bf9ae6e929a", "3a90754fa9f46c861f4a27677a06586868414cc253648dfd980446da3ac4bf5e"},
		{"percent", 640, "f8ed37cd464e89c0de3af59869e295de5f6a8ec0b4edb70c609feda6ae3d3a4f", "7d0db6534f38698646316f2efa9eb4aae2020bb77414a485aa82e2c0a4479b75"},
		{"upper-hex", 640, "077dd952ebc071f574ba22c59ded394d428dca0dae1e94211863343d945fa8ad", "0117abc9a84287b4d6c2a83b2686c5c22e7cc628c13d1c202ce95acb692c7b83"},
		{"lower-hex", 640, "077dd952ebc071f574ba22c59ded394d428dca0dae1e94211863343d945fa8ad", "0117abc9a84287b4d6c2a83b2686c5c22e7cc628c13d1c202ce95acb692c7b83"},
		{"call", 640, "d2cb48b962541e6c6683aab1bbdcb0421e39e4a8143b2290405ab0e23dbce640", "5da9a96d14e7093b6aba750f5af288174d0064cc09ba6213e85c8020a0461a8b"},
		{"mixed-call", 640, "1df48ae62676076841818a8cad19ca652ffd7b32cf9c25253b83ac57298a84a1", "2593190044a5034f1d45695eb0177fee00a82f31f790cd876be6a54901a22ba9"},
		{"longer-name", 640, "44e4dd77d2836e4b5e8243f959d922817933e53a50af963f2785c71d675eac5e", "4fe965915762db461d2d8beacc67f66dc506c79c4a00092c7454371506b782e0"},
		{"TeaLeaf7", 8, "d30601b4255e102f4416d7b833b5f61a0a48c0a083a253ed3be83830b1dffc77", "195f6274861bf937d674501540275969eb04ff4ea6e7c68a1a029fcd356bd8ff"},
		{"tea desk", 8, "c7389bc309a43eaa50befcd23b9beab167ef0e27c64573360a737de05ad09c2d", "84d6fd0d2668c8bb397941997aeb870804ffea1ba5ec4867022c7ccb9ed25b91"},
		{"tea+desk", 8, "82e88a6e137cdd40ebc6d78169a8dde3c4551f46e91093c7eaa98e8b7d92c171", "8969156610587b8d538a8a03951960aee40badd0ba8fdfd383931468040a0561"},
		{"tea%20desk", 10, "3b0fc64d1e1e710140ade91c3bf0b48ded16754e574a6b3961ca3181069ed969", "7d607624bad927d1517a6057d1e22b21cd2f9e3a0f872a0cd1303fbb5df953ba"},
		{"tea%2Bdesk", 10, "9d93359e96cd1628573fbb9cc81b2502485bce2ba7513e5fa7fd4041d8b84c15", "a89c31334d40858da127d48f3dd5b685b7746f79cb6e006cd828c72699142c6e"},
		{"tea%2bdesk", 10, "00b25e8ec78499c5cc77773526f5d884b75963fce2b847041d7b42ef01fa0730", "36dd764fe97dc39af1f4f464f512efa44441a88f32ad724d2ec8e0f65cbc6637"},
		{"price(qty)", 10, "65499212ab4501de8017a1074cd8bb803727a0fef01affd261f0eaf3dfe32260", "ede8f6b8397613d1e58b5f298ce16e2737a962fe86f2f76ab60eaf412460ac44"},
		{"12.5", 4, "88ac1d1738ea95f69664ca34a88f8fd0f4a9c3f1aa089f198b42e412680ee4da", "c96b127e96038b4efed0e9837a9db448a51ee80eda76d27fcddb29fcfa6b9f4a"},
		{"730", 3, "34914aebe3ec8eebd297e96716008133ae57433a15962ad5e59bda4534e70825", "31da5b91ec69008db6b1dfb81e6db10db57ab6bb08ee6f0800c47db900f39c70"},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("%d/%s", tc.n, tc.kind), func(t *testing.T) {
			input := fieldActionInput(tc.kind, tc.n)
			want := pair{tc.two, tc.four}
			whole := read(t, input, tc.n, "whole")
			first := readout(&whole)
			if first != want {
				t.Errorf("state=%d status=%v bytes=%d: 2x=%s 4x=%s, want 2x=%s 4x=%s",
					whole.State, whole.Facts.Status, len(input), first.two, first.four, want.two, want.four)
			}
			for _, mode := range []string{"boundary", "bytewise"} {
				row := read(t, input, tc.n, mode)
				if got := readout(&row); got != first {
					t.Errorf("%s changed cleared-input result: 2x=%s 4x=%s, whole 2x=%s 4x=%s",
						mode, got.two, got.four, first.two, first.four)
				}
			}
			// Replace the current lane with another spelling before reading
			// the retained first result. No source buffer remains available.
			read(t, "Desk9", 5, "whole")
			if got := readout(&whole); got != first {
				t.Errorf("Reset changed retained vectors: 2x=%s 4x=%s, original 2x=%s 4x=%s",
					got.two, got.four, first.two, first.four)
			}
		})
	}
}

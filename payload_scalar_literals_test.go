package secvec

import (
	"github.com/yaklang/secvec/vecplan"
	"math/rand"
	"strings"
	"testing"
)

// Step is the unfiltered streaming reference, including all suffix outputs.
type literalStepReference struct{ m *miniMaskAC }

func (r literalStepReference) matches(b []byte) (bits uint64) {
	var state uint16
	for _, c := range b {
		next, out, _ := r.m.step(state, c)
		state = next
		bits |= out
	}
	return
}

func TestLiteralSetStreamingParity(t *testing.T) {
	r := rand.New(rand.NewSource(471))
	for _, count := range []int{2, 25, 160} {
		pats := []miniMaskACPat{{0, "ab"}, {1, "bc"}, {2, "abc"}, {3, "b"}, {4, "ab"}, {5, "\x00"}, {6, "a\x00a"}}
		corpus := []byte("a\x00ab!\x00a")
		for i := 0; i < count; i++ {
			var term [8]byte
			r.Read(term[:])
			pats = append(pats, miniMaskACPat{i % 64, string(term[:])})
			corpus = append(corpus, term[:]...)
			corpus = append(corpus, "cabC"...)
		}
		stream, set := literalStepReference{newMiniMaskAC(pats)}, newMiniMaskAC(pats)
		for i := range corpus {
			field := corpus[i:min(i+1+r.Intn(65), len(corpus))]
			if a, b := set.matches(field), stream.matches(field); a != b {
				t.Fatalf("%d patterns, offset %d: %x vs %x", count, i, a, b)
			}
		}
	}
}

func TestLiteralSetTerminalParity(t *testing.T) {
	// Cover hits on both sides of each 32-start block, a late hit whose
	// prefix begins in the preceding block, and spurious low-six-bit hits.
	pats := []miniMaskACPat{
		{0, "ab"}, {1, "abc"}, {2, "defghijklabc"}, {3, "%0d"},
		{4, "bc"}, {5, "a\x00b"}, {6, "c5"}, {63, "efghijklabc"},
	}
	stream, set := literalStepReference{newMiniMaskAC(pats)}, newMiniMaskAC(pats)
	r := rand.New(rand.NewSource(1784))
	var b [257]byte
	for i := 0; i < 128; i++ {
		for _, term := range []string{"AB", "DeFGhiJKLABC", "%0D", "\x00A\x00b", "c5", "a\x22\xff", ""} {
			for j := range b {
				b[j] = '!'
			}
			copy(b[i:], term)
			for _, field := range [][]byte{b[:i+len(term)], b[:min(128, i+len(term)+64)], b[:]} {
				if got, want := set.matches(field), stream.matches(field); got != want {
					t.Fatalf("offset %d length %d term %q: %x vs %x", i, len(field), term, got, want)
				}
			}
			r.Read(b[:])
			copy(b[i:], term)
			copy(b[244:], "DEFGHIJKLABC")
			if got, want := set.matches(b[:]), stream.matches(b[:]); got != want {
				t.Fatalf("binary field at %d: %x vs %x", i, got, want)
			}
		}
	}
}

func TestScalarRecordFactsAndFallback(t *testing.T) {
	for _, suffix := range []string{"tea%2cmilk", "value%2526", "leaf=value&role=reader", "notes&item[0]=red&item[1]=blue", "item.zip%00.txt", "file%EF%BC%8Etxt", "eyJ.%0D%0A", "ok;z=42", "a%26b%3Dc", "name\u200b.txt"} {
		field := []byte("category=seasonal&department=delivery&choice=" + suffix)
		mask := computeBytePresenceMask(field)
		facts := classifyScalarLiterals(field, &mask)
		if facts == unknownScalarFacts {
			t.Fatal("did not exercise the shared set")
		}
		if got, want := uint64(facts)&scalarListMask, hppRecordTokens.matches(field); got != want {
			t.Errorf("record facts %q: %x vs %x", suffix, got, want)
		}
		if got, want := hppScalarTokens(nil, field, &mask, facts), hppScalarTokens(nil, field, &mask, unknownScalarFacts); got != want {
			t.Errorf("record %q: %v vs %v", suffix, got, want)
		}
		if got, want := uploadFilenameTokens(field, false, &mask, facts), uploadFilenameMasked(field, false, &mask); got != want {
			t.Errorf("filename %q: %v vs %v", suffix, got, want)
		}
		if got, want := (literalEvidence{}).uploadConfigWithTokens(field, &mask, facts), uploadConfigMasked(field, &mask); got != want {
			t.Errorf("config %q: %v vs %v", suffix, got, want)
		}
	}
}

func TestPlainListPreservesConflicts(t *testing.T) {
	for _, pair := range []struct{ v, f string }{
		{"item=1&sort=blue&scope=local", ""},
		{"A=one&a=two&color=red%2Cblue", ""},
		{"role=reader%2Cadmin&next=page", ClassHPP},
		{"item=3&price=12.50&price=0.75", ClassHPP},
		{"first.name=one&first+name=two&first_name=three", ClassHPP},
		{"item=1&order=2&item[3]=blue&item[]=pink", ""},
		{"item=1&order=2&item[store]=blue&item[]=pink", ClassHPP},
		{"_METHOD=patch&is_admin=1", ClassHTTPSmuggling},
	} {
		if got := hppAssignmentListProofMode([]byte(pair.v), false, true); got.family != pair.f {
			t.Errorf("record %q: %+v, want %q", pair.v, got, pair.f)
		}
	}
}

func TestSharedJSONStructure(t *testing.T) {
	for _, v := range []string{
		"{\"book\":\"Atlas\",\"column\":231,\"tags\":[\"City\",\"Region\"]}",
		"{\"nested\":[{\"n\":3.5e10}]}",
		"{\"n\":1e309}",
		"{\"book\":[\"Atlas\"}}",
		"{\"name\":\"alpha\",\"name\":\"beta\",}",
		"{\"title\":\"literal\",\"doc\":\"\\u0001\"}",
		"{\"oneOf\":[],\"allOf\":[],\"anyOf\":[],\"anyOf\":[],\"allOf\":[]}",
		strings.Repeat("[", 45) + "1" + strings.Repeat("]", 45),
	} {
		b := []byte(v)
		want := (*quoteIndex)(nil).scan(b, true, true, true, nil)
		if want.family == "" {
			want = structuredArgument(b)
		}
		if want.family == "" {
			want = jsonParserDifferential(b, true)
		}
		if got := proveScalar(b); got != want {
			t.Errorf("record %q: %+v, want %+v", v, got, want)
		}
	}
	for k, want := range map[string]vecplan.MemberRole{"AllowPrivilegeEscalation": vecplan.MemberEscalation, "  Account_ROLE  ": vecplan.MemberAccessRole, "SCRIPT": vecplan.MemberInstruction, "UsEr_Id": vecplan.MemberIdentity, "catalogItem": vecplan.MemberOther} {
		if got := argumentMember([]byte(k)); got != want {
			t.Errorf("%q: %v, want %v", k, got, want)
		}
	}
}

func TestFilenameExtensionUsesLocalSpelling(t *testing.T) {
	// A percent in the basename disqualifies a clean double extension,
	// but the standalone suffix has no stem alphabet requirement.
	for _, tc := range []struct{ value, want string }{
		{"monthly%20report.PHTML", "alt_script_extension"},
		{"year%2024/photo.phtml", "alt_script_extension"},
		{"monthly%20report.png", ""},
		{"monthly%20report.php.png", ""},
		{"year%2024/photo.php.png", "double_extension_upload"},
		{"image_001.png", ""},
	} {
		raw := []byte(tc.value)
		mask := computeBytePresenceMask(raw)
		if got := uploadFilenameTokens(raw, false, &mask, classifyScalarLiterals(raw, &mask)); got.chain != tc.want {
			t.Fatalf("filename %q produced %q, want %q", tc.value, got.chain, tc.want)
		}
	}
}

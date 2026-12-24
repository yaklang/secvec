package secvec

import (
	"math/rand"
	"strings"
	"testing"
)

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
		stream, set := newMiniMaskAC(pats), newLiteralSet(pats)
		if (len(set.trans) > 1<<16) != (count == 160) {
			t.Fatalf("unexpected test table size %d for %d patterns", len(set.trans), count)
		}
		for i := range corpus {
			field := corpus[i:min(i+1+r.Intn(65), len(corpus))]
			if a, b := set.matches(field), stream.matches(field); a != b {
				t.Fatalf("%d patterns, offset %d: %x vs %x", count, i, a, b)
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
		if got, want := uint64(facts)&((1<<sfJWT)-1), hppRecordTokens.matches(field); got != want {
			t.Errorf("record facts %q: %x vs %x", suffix, got, want)
		}
		if got, want := hppScalarTokens(nil, field, &mask, facts), hppNamedScalarMasked(nil, field, &mask); got != want {
			t.Errorf("record %q: %v vs %v", suffix, got, want)
		}
		if got, want := uploadFilenameTokens(field, false, &mask, facts), uploadFilenameMasked(field, false, &mask); got != want {
			t.Errorf("filename %q: %v vs %v", suffix, got, want)
		}
		if got, want := uploadConfigTokens(field, &mask, facts), uploadConfigMasked(field, &mask); got != want {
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
		if got := hppAssignmentListProof([]byte(pair.v), false); got.family != pair.f {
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
		want := jsonLargeStructuralProof(b)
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
	for k, want := range map[string]memberRole{"AllowPrivilegeEscalation": escalationMember, "  Account_ROLE  ": accessRoleMember, "SCRIPT": instructionMember, "UsEr_Id": identityMember, "catalogItem": otherMember} {
		if got := argumentMember([]byte(k)); got != want {
			t.Errorf("%q: %v, want %v", k, got, want)
		}
	}
}

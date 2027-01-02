package secvec_tests

import (
	"bytes"
	"math"
	"strings"
	"testing"

	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
)

func TestCodingScopeAndPrefix(t *testing.T) {
	for _, test := range []struct {
		word            string
		screen, capture plans.Coding
	}{
		{"", 0, 0}, {"identity", plans.CodingIdentity, 0}, {"identity, GZip", plans.CodingGzip, plans.CodingGzip},
		{"gzip, identity", plans.CodingGzip, plans.CodingGzip}, {"x-gZip", plans.CodingGzip, plans.CodingGzip},
		{"x-deflate", plans.CodingDeflate, plans.CodingDeflate}, {"deflate, identity", plans.CodingDeflate, plans.CodingDeflate},
		{"identity, deflate", plans.CodingDeflate, plans.CodingDeflate}, {"iDentity,deflate", 0, plans.CodingDeflate},
		{"gzip, deflate", 0, plans.CodingGzip | plans.CodingDeflate}, {"br", plans.CodingOther, 0}, {"zstd", plans.CodingOther, 0},
		{" gzip ", 0, plans.CodingGzip}, {"zip", 0, 0}, {"gzip; a=b", 0, plans.CodingGzip},
	} {
		for _, token := range []string{test.word, strings.ToUpper(test.word)} {
			for _, prefix := range []struct {
				s    string
				want plans.Coding
			}{
				{"", 0}, {"\x1f\x8b", 0}, {"\x1f\x8b\x08", plans.CodingGzip}, {"\x1f\xc2\x8b\x08", plans.CodingRestoredGzip},
				{"\x78", 0}, {"\x78\x01", plans.CodingDeflate}, {"\x78\x5e", plans.CodingDeflate},
				{"\x78\x9c", plans.CodingDeflate}, {"\x78\xda", plans.CodingDeflate}, {"\x78\xfe", 0},
			} {
				raw := []byte(prefix.s)
				a := plans.BodyCoding(raw, []byte(token), true)
				b := plans.BodyCoding(raw, []byte(token), false)
				if a.Prefix != prefix.want || b.Prefix != prefix.want || a.Declared != test.screen || b.Declared != test.capture {
					t.Fatalf("%q prefix %x: %+v %+v", token, raw, a, b)
				}
			}
		}
	}
}
func TestHTTPBodyPrefixLimits(t *testing.T) {
	plain := []byte("sample body")
	for _, encoded := range [][]byte{gzipBytesHelper(t, plain), zlibBytesHelper(t, plain)} {
		for _, limit := range []int{1, len(plain) - 1, len(plain), len(plain) + 1, 0, -1, math.MaxInt} {
			n := len(plain)
			if limit > 0 && limit < n {
				n = limit
			}
			got := secvec.ReadHTTPBodyPrefix(encoded, nil, limit)
			if !got.Decoded || !bytes.Equal(got.Data, plain[:n]) || (got.Issue&secvec.HTTPBodyDecodeLimit != 0) != (n < len(plain)) {
				t.Fatalf("decoded length %d limit %d issue %v", len(got.Data), limit, got.Issue)
			}
		}
	}
	if got := secvec.ReadHTTPBodyPrefix(plain, []byte("gzip"), 16); got.Decoded || got.Issue&secvec.HTTPContentCoding == 0 || !bytes.Equal(got.Data, plain) {
		t.Fatal("invalid member lost")
	}
	if got := secvec.ReadHTTPBodyPrefix(plain, nil, 16); got.Decoded || got.Issue != 0 || !bytes.Equal(got.Data, plain) {
		t.Fatal("unencoded body changed")
	}
}

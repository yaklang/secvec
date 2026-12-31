//go:build minirehs_regions

package secvec_tests

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
	sv "github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
)

func TestCommittedGrammarWorkByOccurrence(t *testing.T) {
	var session sv.FieldSession
	const packet = "GET /?a=abc&b=%31%2B2 HTTP/1.1\r\nHost: example.test\r\nCookie: k=blue; k=blue; old=ab%2\r\n\r\n"
	for _, stride := range []int{len(packet), 1, 3, 7, 11, len(packet)} {
		var sum ragel.GrammarStats
		duplicates := 0
		err := session.ResetHTTP(plans.FlowRequest, 0, func(f sv.FieldResult) {
			a := f.TextWork
			if a.Fields != 1 || a.RawBytes != f.Facts.Raw.Bytes || a.DerivedBytes != f.Facts.Derived.Bytes || a.JoinedBytes > a.DerivedBytes || a.JoinedBytes < 0 || a.MatcherSteps < 0 || a.IslandStarts < 0 {
				t.Errorf("stride=%d field=%d raw=%d derived=%d work=%+v", stride, f.Identity.Ordinal, f.Facts.Raw.Bytes, f.Facts.Derived.Bytes, a)
			}
			sum.Fields += a.Fields
			sum.RawBytes += a.RawBytes
			sum.DerivedBytes += a.DerivedBytes
			sum.JoinedBytes += a.JoinedBytes
			sum.MatcherSteps += a.MatcherSteps
			sum.IslandStarts += a.IslandStarts
			if f.Identity.Part == plans.FlowCookieValue && a.RawBytes == 4 && f.Shared {
				duplicates++
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		data := []byte(packet)
		for i := 0; i < len(data); i += stride {
			j := min(len(data), i+stride)
			if n, err := session.Feed(data[i:j], j == len(data)); err != nil || n != j-i {
				t.Fatalf("stride %d chunk %d used %d err %v", stride, i, n, err)
			}
		}
		w := session.Coverage().Machine
		if duplicates != 2 || sum.Fields != w.Fields || sum.RawBytes != w.RawBytes || sum.DerivedBytes != w.DerivedBytes || sum.JoinedBytes != w.JoinedBytes || sum.MatcherSteps != w.MatcherSteps || sum.IslandStarts != w.IslandStarts {
			t.Fatalf("stride=%d duplicates=%d sum=%+v machine=%+v", stride, duplicates, sum, w)
		}
	}
}

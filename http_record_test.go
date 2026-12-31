//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
	"testing"
)

func TestRecordProtobufShape(t *testing.T) {
	// The single child's validity can be established deeper than the
	// extraction limit. Invalid nested prefixes must not become fields.
	good, bad := []byte{8, 128, 1, 16, 1}, []byte{8, 128}
	for i := 0; i < 40; i++ {
		good, bad = rpcTestScalar(string(good)), rpcTestScalar(string(bad))
	}
	plan, err := vecplan.ArgumentMembers(plans.RPCMembers(0))
	if err != nil {
		t.Fatal(err)
	}
	var reader ragel.LengthOperandReader
	check := func(input []byte) bool {
		t.Helper()
		var valid bool
		for cut := 0; cut <= len(input); cut++ {
			if err := reader.Reset(plan, len(input)); err != nil {
				t.Fatal(err)
			}
			for i, chunk := range [][]byte{input[:cut], input[cut:]} {
				n, err := reader.Feed(chunk, i == 1)
				if err != nil {
					t.Fatal(err)
				}
				if reader.Summary().Status&(ragel.Invalid|ragel.Truncated|ragel.Overflow) != 0 {
					break
				}
				if n != len(chunk) {
					t.Fatal("short member read", n)
				}
			}
			summary := reader.Summary()
			if summary.Status&ragel.Overflow != 0 {
				t.Fatal("lost member to budget", summary)
			}
			result := summary.Status == 0 && summary.Bytes == len(input) && summary.Fields > 0
			if cut > 0 && valid != result {
				t.Fatal("chunk-dependent record", cut)
			}
			valid = result
		}
		return valid
	}
	if !check(good) || check(bad) {
		t.Fatal("nested schema check changed")
	}
	if !check([]byte{11, 10, 1, 'a', 12}) {
		t.Fatal("closed group not recognized")
	}
}

//go:build minirehs_regions

package secvec

import (
	"testing"

	"github.com/yaklang/secvec/vecplan"
)

func TestHTTPNumericDecodedField(t *testing.T) {
	for _, tc := range []struct {
		text string
		sql  bool
	}{
		{"  2 AND 1=1  ", true},
		{"\t002 AND 71=71\t", true},
		{"4 OR 55=55 IS NULL", true},
		{"4 OR 55=55 IS NOT TRUE", true},
		{"4 OR 55=55 IS NOT", false},
		{"4 OR 55=55 IS NOT TRUE today", false},
		{"4 OR 55=55 kg", false},
		{"55=55", false},
		{"4 OR\n55=55", false},
	} {
		view := trimScalar([]byte(tc.text))
		match := vecplan.SQLExpressions().MatchNumericView(view)
		if match != tc.sql {
			t.Errorf("%q: expected numeric predicate %v, got %v", tc.text, tc.sql, match)
		}
		mask := computeBytePresenceMask(view)
		proof := decodedScalarOperationMasked(view, &mask)
		if (proof.family == HTTPBehaviorSQL.Family()) != tc.sql {
			t.Errorf("%q: expected SQL %v, got %+v", tc.text, tc.sql, proof)
		}
	}
}

package secvec_tests

import (
	"reflect"
	"testing"

	"github.com/yaklang/secvec/vecplan"
)

// Project has no access to the original bytes. If its complete inputs
// coincide, no deterministic projector can produce the two required values.
// This precondition can be diagnosed independently of the projection code.
func TestProjectorInputsDistinguishCoordinates(t *testing.T) {
	for _, tc := range []struct {
		coordinate, left, right string
	}{
		{"entropy", "aabb", "aaab"},           // one bit vs less than one
		{"nesting", "a(b)+c(d)", "a(b+c(d))"}, // one level vs two
	} {
		t.Run(tc.coordinate, func(t *testing.T) {
			left := vecplan.Payload([]byte(tc.left))
			right := vecplan.Payload([]byte(tc.right))
			if reflect.DeepEqual(left, right) {
				t.Errorf("identical FieldFacts for %q and %q cannot encode different %s", tc.left, tc.right, tc.coordinate)
			}
		})
	}
}

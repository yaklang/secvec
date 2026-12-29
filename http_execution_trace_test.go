//go:build minirehs_regions

package secvec

import (
	"reflect"
	"testing"
)

func TestForcedLampDifferencesAreLocal(t *testing.T) {
	a, b := LampBit(LampSQLPredicate), LampBit(LampBracketOverflow)
	normal := []islandDiagFieldEntry{{litMask: a}, {litMask: b}}
	forced := []islandDiagFieldEntry{{yieldMask: a | b}, {yieldMask: b}, {yieldMask: a}}
	if got := forcedDifferences(normal, forced); got != a|b {
		t.Errorf("unrelated lamps hid missing local evidence %x", got)
	}
	if !reflect.DeepEqual(normal, []islandDiagFieldEntry{{litMask: a}, {litMask: b}}) {
		t.Fatal("mutated diagnostic input")
	}
}

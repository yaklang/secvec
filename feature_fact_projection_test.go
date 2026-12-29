//go:build minirehs_regions

package secvec

import (
	"reflect"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/projector"
)

// A detached model input must not keep a borrowed buffer, a workspace,
// a getter or an interface that can provide arbitrary field data.
func TestFeatureDetachedProjectionBoundary(t *testing.T) {
	var check func(reflect.Type, string)
	check = func(x reflect.Type, path string) {
		switch x.Kind() {
		case reflect.Pointer, reflect.UnsafePointer, reflect.Uintptr, reflect.Interface, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan, reflect.String:
			t.Errorf("borrowable state in %s (%s)", path, x)
		case reflect.Struct:
			for i := 0; i < x.NumField(); i++ {
				f := x.Field(i)
				check(f.Type, path+"."+f.Name)
			}
		case reflect.Array:
			check(x.Elem(), path+"[]")
		}
	}
	for _, v := range []any{ragel.FieldFacts{}, ragel.GrammarEvent{}, projector.Projection{}, projectedField{}, projectionCoverage{}} {
		x := reflect.TypeOf(v)
		check(x, x.String())
	}

	// A numeric observation can be committed without an input slice,
	// terminal plan, HTTP adapter or workspace. Missing is not zero.
	f := ragel.FieldFacts{Role: plans.QueryValue, RawStart: 11, RawEnd: 19}
	f.Raw.Bytes = 8
	f.Raw.Surface.Committed = true
	f.Raw.Surface.Depth = 2
	var row projector.Projection
	if !projector.Into(&f, ragel.RawView, &row) || !row.Has(DimBracketNesting) || row.Vector[DimBracketNesting] != .28 || row.Has(Dim2xHasHTTPCtx) || row.Complete() {
		t.Fatal("partial structure lost or misrepresented as a complete model input")
	}
	f.Raw.Surface.Depth = 0
	var next projector.Projection
	if !projector.Into(&f, ragel.RawView, &next) || !next.Has(DimBracketNesting) || next.Vector[DimBracketNesting] != 0 || row.Vector[DimBracketNesting] != .28 {
		t.Fatal("measured zero lost, or next projection modified the previous snapshot")
	}
	if projector.Into(nil, ragel.RawView, &next) || next != (projector.Projection{}) {
		t.Fatal("failed projection retained previous output")
	}
}

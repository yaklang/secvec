//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	sv "github.com/yaklang/secvec"
	"math"
	"reflect"
	"testing"
)

// An independent observation must survive message erasure and repeated
// projection in a different order. A cached SVBC vector is not an input.
func TestBusinessFactsRebuild(t *testing.T) {
	typ := reflect.TypeOf(sv.HTTPBusinessObservation{})
	var check func(reflect.Type)
	check = func(tpe reflect.Type) {
		switch tpe.Kind() {
		case reflect.Struct:
			for k := 0; k < tpe.NumField(); k++ {
				check(tpe.Field(k).Type)
			}
		case reflect.Array:
			if tpe.Len() == len(sv.HTTPBusinessVector{}) && tpe.Elem().Kind() == reflect.Float32 {
				t.Fatal("observation retains a completed business vector")
			}
			check(tpe.Elem())
		case reflect.String, reflect.Pointer, reflect.Slice, reflect.Map, reflect.Func, reflect.Interface, reflect.UnsafePointer:
			t.Fatalf("unexpected live state %s", tpe)
		}
	}
	check(typ)
	d, cfg := businessWorker(t)
	w := new(sv.HTTPRegionWorkspace)
	defer w.Close()
	raw := businessRequest("{\"metric\":\"temperature\",\"value\":81,\"sku\":\"blue\",\"quantity\":2}")
	_, obs, err := d.DetectBusinessInto(raw, cfg, nil, w)
	if err != nil || !obs.Complete() || !obs.Cooccurs(sv.HTTPBusinessOrder, sv.HTTPBusinessMetric) {
		t.Fatalf("incomplete business snapshot %v", err)
	}
	clear(raw)
	var before [4]sv.HTTPBusinessVector
	for i := range before {
		v, ok := obs.Projection(sv.HTTPBusinessView(i))
		if !ok {
			t.Fatalf("missing view %d", i)
		}
		before[i] = v
	}
	if _, _, err = d.DetectBusinessInto(businessQuery("q=tree&page=5"), cfg, nil, w); err != nil {
		t.Fatal(err)
	}
	for i := 3; i >= 0; i-- {
		v, ok := obs.Projection(sv.HTTPBusinessView(i))
		if !ok {
			t.Fatal("lost view", i)
		}
		for j, x := range v {
			if math.Float32bits(x) != math.Float32bits(before[i][j]) {
				t.Fatalf("changed view %d dim %d", i, j)
			}
		}
	}
	var absent sv.HTTPBusinessObservation
	if _, ok := absent.Projection(sv.BusinessFieldView); ok {
		t.Fatal("unobserved business input appeared complete")
	}
}

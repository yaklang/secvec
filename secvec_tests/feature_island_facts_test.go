package secvec_tests

import (
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/morpheme"
	sv "github.com/yaklang/secvec"
)

func TestIslandFactsWithoutWorkspace(t *testing.T) {
	var saved sv.IslandObservation
	var check func(reflect.Type)
	check = func(typ reflect.Type) {
		switch typ.Kind() {
		case reflect.Struct:
			for i := 0; i < typ.NumField(); i++ {
				check(typ.Field(i).Type)
			}
		case reflect.Array:
			if typ.Len() == 138 && typ.Elem().Kind() == reflect.Float32 {
				t.Fatal("retained relation vector")
			}
			check(typ.Elem())
		case reflect.String, reflect.Slice, reflect.Map, reflect.Pointer, reflect.Uintptr, reflect.UnsafePointer, reflect.Interface, reflect.Func:
			t.Fatalf("snapshot retains mutable state or spelling %v", typ)
		}
	}
	check(reflect.TypeOf(saved))
	w := morpheme.NewWorkspace()
	if saved.Capture(nil) || saved.Capture(w) {
		t.Fatal("uncommitted")
	}
	if _, ok := saved.ContentFeatures(); ok {
		t.Fatal("premature projection")
	}
	for _, text := range []string{"", "é and green", "x = calc(value, 2)", "x%28a%29+%3D+42", "{\"team\":\"North\",\"page\":3}", "【日】Ａ＋Ｂ", "(2+3)*4=20", strings.Repeat("style(red, 3); ", 75)} {
		buf := []byte(text)
		cfg := morpheme.DefaultConfig()
		w.Reset(cfg)
		w.FeedChunk(buf[:len(buf)/2])
		if saved.Capture(w) {
			t.Fatal("unfinished")
		}
		if _, ok := saved.Features(); ok {
			t.Fatal("stale snapshot")
		}
		w.FeedChunk(buf[len(buf)/2:])
		w.Finish()
		a := w.ProjectCoreVector()
		ref1 := sv.ProjectIslandFeatures(w, &a)
		ref2 := sv.ProjectIslandFeatures(w, nil)
		if !saved.Capture(w) {
			t.Fatal("capture")
		}
		clear(buf)
		w.Scan([]byte("empty input follows"), cfg)
		if n := testing.AllocsPerRun(12, func() {
			b, ok := saved.ContentFeatures()
			if !ok || b != ref2 {
				t.Fatal("content")
			}
			c, ok := saved.Features()
			if !ok || c != ref1 {
				t.Fatal("wire")
			}
			sem := saved.Semantic()
			v, ok := sem.CoreVector()
			if !ok || v != a {
				t.Fatal("semantic")
			}
		}); n != 0 {
			t.Fatalf("allocated %g", n)
		}
	}
}

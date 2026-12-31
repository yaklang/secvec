package secvec

import (
	"reflect"
	"testing"
)

// Inspect the entire reusable allocation, not only the rows in the last message.
func retainsSpelling(b *httpParamBatch) bool {
	for _, slot := range b.slots[:cap(b.slots)] {
		if slot.name != "" || slot.value != "" {
			return true
		}
	}
	return false
}

func committedPartWidths(b *httpParamBatch) bool {
	if b.views == nil || len(b.views.fields) != len(b.slots) {
		return false
	}
	for i, v := range b.slots {
		if b.views.fields[i].rawWidth != len(v.value) {
			return false
		}
	}
	return true
}

func TestBatchNoFieldSourceTable(t *testing.T) {
	ty := reflect.TypeOf(httpParamBatch{})
	for i := 0; i < ty.NumField(); i++ {
		f := ty.Field(i)
		if (f.Type.Kind() == reflect.Array || f.Type.Kind() == reflect.Slice) && f.Type.Elem().Kind() == reflect.Slice && f.Type.Elem().Elem().Kind() == reflect.Uint8 {
			t.Errorf("retained positional raw field stream %s", f.Name)
		}
	}
	b := httpParamBatch{slots: []httpParamRef{{value: "previous"}, {name: "new"}}}
	b.slots = b.slots[:0]
	if !retainsSpelling(&b) {
		t.Fatal("undetected source past active slots")
	}
	clear(b.slots[:cap(b.slots)])
	if retainsSpelling(&b) {
		t.Fatal("released fields still referenced")
	}
}

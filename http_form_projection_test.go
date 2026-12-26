package secvec

import (
	"strings"
	"testing"
)

func TestCompiledFormViewsAndSource(t *testing.T) {
	long := strings.Repeat("a+", 13)
	tail := strings.Repeat("Ab0x", 6) + "AZ=="
	request := "SeLeCt=id+name&xselect=a+b&na+me=raw&path=%2B%26%3D&long=" + long + "&" + tail + "&k=value=="
	want := []string{"id name", "xselect=a b", "na me=raw", "%2B%26%3D", strings.Repeat("a ", 13), tail, "value=="}
	for _, loc := range []ParamLocation{LocQuery, LocBody} {
		b := &httpParamBatch{regions: &httpRegionBudget{screen: true}, views: &httpParamViews{}}
		b.init()
		raw := []byte(request)
		n := extractPairs(raw, nil, "", loc, b, 64, false, &assignmentRecord{})
		if n != len(want) || len(b.slots) != n || string(raw) != request {
			t.Fatalf("loc %v fields %d/%d", loc, n, len(b.slots))
		}
		for j, v := range want {
			if string(b.rawSlices[j]) != v {
				t.Fatalf("loc %v item %d got %q want %q", loc, j, b.rawSlices[j], v)
			}
		}
		if b.slots[0].value != "id+name" || b.slots[2].name != "na+me" || b.slots[5].name != "_raw" || b.views.fields[3].formPlus || b.views.fields[6].formPlus {
			t.Fatal("wire data or view flags changed")
		}
	}
}

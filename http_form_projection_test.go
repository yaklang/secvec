package secvec

import (
	"slices"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/vecplan"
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
		var operands [][]byte
		n := collectFormModel(raw, loc, b, 64, &operands)
		if n != len(want) || len(b.slots) != n || string(raw) != request {
			t.Fatalf("loc %v fields %d/%d", loc, n, len(b.slots))
		}
		for j, v := range want {
			if string(operands[j]) != v {
				t.Fatalf("loc %v item %d got %q want %q", loc, j, operands[j], v)
			}
		}
		if b.slots[0].value != "id+name" || b.slots[2].name != "na+me" || b.slots[5].name != "_raw" || b.views.fields[3].formPlus || b.views.fields[6].formPlus {
			t.Fatal("wire data or view flags changed")
		}
	}
}

// The compatibility column intentionally observes the model's space
// spelling for BOTH locations. FlowQuery independently retains a literal
// plus at the transport layer. Original values stay attached to the pair.
func collectFormModel(raw []byte, loc ParamLocation, b *httpParamBatch, limit int, audit ...*[][]byte) int {
	projectionWord := slices.Index(fieldplan.CommonNameWords(), "select")
	var fields ragel.FormPair
	c := screenFormFields.Read(raw)
	for len(b.slots) < limit && c.Next(&fields, nil) {
		start, end := fields.Start, fields.End
		if end == start {
			continue
		}
		d := c.Details()
		spelling := start
		key := "_raw"
		if fields.Equal > start && !(d.PaddingOnly && fields.RawBase64Alphabet && fields.Equal-start >= 22 && (end-start)%4 == 0) {
			key = string(raw[start:fields.Equal])
			start = fields.Equal + 1
			if !d.KeyPlus && (!fields.Name.Contains || fields.Name.Exact || vecplan.FormNames().WholeFirst(fields.Name, projectionWord, fields.Equal-fields.Start)) {
				spelling = start
			}
		}
		dst := b.allocScratch(end - spelling)
		changed, ok := c.CopyWithEdits(dst, spelling, end, nil)
		if !ok {
			panic("unavailable model spelling")
		}
		b.current = httpFieldMeta{formPlus: changed}
		if fields.Observed && spelling == start && key != "_raw" {
			b.current.observed = segmentInspected | segmentFlags(fields.ValueFlags)
			if fields.Rooted {
				b.current.observed |= segmentByte['/']
			}
		}
		b.addBytes(loc, key, string(raw[start:end]), dst)
		if len(audit) > 0 {
			*audit[0] = append(*audit[0], dst)
		}
	}
	return len(b.slots)
}

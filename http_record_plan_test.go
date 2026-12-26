//go:build minirehs_regions

package secvec

import (
	"strings"
	"testing"
)

func TestHTTPRecordProof(t *testing.T) {
	for _, tc := range []struct {
		data   string
		cookie bool
		want   byte
	}{
		{`{}`, false, recordObjectList | recordAny},
		{`{"i":1,"v":[{"i":0}]}`, false, recordObject | recordObjectList | recordAny},
		{`{"i":1,"v":[{"i":0}],"I":3}`, false, 0},
		{`[{"a":1},{"a":0}]`, false, recordObjectList | recordAny},
		{`["one;two",2]`, false, 0},
		{`["one;two",2]`, true, recordAny},
		{`{"a":"https://example.test/note"}`, true, recordObject | recordObjectList | recordAny},
		{`{"a":"https://example.test//note"}`, true, 0},
		{`{"a":"text","role":false}`, true, 0},
		{`{"_proto_type":"field"}`, true, 0},
		{`{"_a.b":"ok"}`, true, recordObject | recordObjectList | recordAny},
		{`{"_a.b":"ok"}`, false, 0},
		{`{"a":"eYjA"}`, true, 0},
		{`{"a":0,"b":"valid"}tail`, true, 0},
		{strings.Repeat(`{"a":[`, 15) + "0" + strings.Repeat(`]}`, 15), true, 0},
	} {
		if got := fieldRecordShape([]byte(tc.data), true, tc.cookie); got != tc.want|recordChecked {
			t.Errorf("record %q cookie=%t got=%d want=%d", tc.data, tc.cookie, got, tc.want|recordChecked)
		}
	}
}

func TestHTTPRecordRoleIsolation(t *testing.T) {
	var m httpFieldMeta
	raw := []byte(`{"_a.b":"ok"}`)
	view := []byte(`["hello",0]`)
	if !m.recordForm(raw, false, true, recordObject) || m.recordForm(raw, false, false, recordAny) ||
		!m.recordForm(view, true, false, recordAny) || m.recordForm(view, true, true, recordObjectList) ||
		!m.recordForm(raw, false, true, recordObjectList) || m.recordForm(view, true, false, recordObject) {
		t.Fatal("record classification escaped its view or field role")
	}
	if n := testing.AllocsPerRun(100, func() {
		var m httpFieldMeta
		if !m.recordForm(raw, false, true, recordObject) {
			panic("record shape")
		}
	}); n != 0 {
		t.Fatalf("record allocations=%v", n)
	}
}

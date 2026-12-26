//go:build minirehs_regions

package secvec

import (
	"encoding/base64"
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

func TestHTTPRecordLabelRoles(t *testing.T) {
	engine := getRulesEngine()
	for _, tc := range []struct {
		body  string
		roles byte
	}{
		{"{\"state\":15}", labelArgument | labelCookie | labelAdmission | labelHeader},
		{"{\"_v.1\":12}", labelCookie | labelAdmission | labelHeader},
		{"{\"action\":1}", labelCookie | labelAdmission | labelHeader},
		{"{\"command\":1}", 0},
		{"{\"metric\":\"kid\"}", labelArgument | labelCookie},
		{"{\"a\":1}", labelArgument | labelCookie},
		{"{\"a\":1,\"A\":2}", 0},
		{"{\"total\":[1]}", labelArgument},
		{"{\"info\":1}junk", 0},
	} {
		src := base64.RawStdEncoding.EncodeToString([]byte(tc.body))
		for _, ending := range []string{"", "==", "=%3d%3D"} {
			var m httpFieldMeta
			b := []byte(src + ending)
			want := tc.roles
			if len(b) < 12 {
				want = 0
			}
			if got := m.labelRoles(b, engine); got != labelChecked|want {
				t.Errorf("%s suffix %q profiles=%x want=%x", tc.body, ending, got, want|labelChecked)
			}
			if m.rawRecord != 0 || m.normRecord != 0 {
				t.Fatal("derived label contaminated raw or normalized facts")
			}
			var shared httpFieldMeta
			shared.shareValueFacts(&m)
			if shared.labelRecord != m.labelRecord || shared.rawRecord != 0 || shared.normRecord != 0 {
				t.Fatal("inconsistent shared label facts")
			}
		}
	}
	var partial httpFieldMeta
	if partial.labelRoles([]byte("eyJmb28iOjF9%3D="), engine) != labelChecked {
		t.Fatal("interior escaping accepted")
	}
}

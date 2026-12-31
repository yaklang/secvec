//go:build minirehs_regions

package secvec

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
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
		roles := fieldRecordRoles([]byte(tc.data), true)
		got := roles & 0xf
		if tc.cookie {
			got = roles >> 4
		}
		if got != tc.want|recordChecked {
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
	// These bits describe only the independent expectation table. The
	// committed production returns one answer per role and spelling.
	const (
		labelArgument byte = 1 << iota
		labelCookie
		labelAdmission
		labelHeader
	)
	b := ragel.NewBuilder()
	if err := declareArgumentRecord(b); err != nil {
		t.Fatal(err)
	}
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	scanner, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer scanner.Close()
	capture := func(src []byte) argumentRecordTracks {
		t.Helper()
		return captureArgumentRecord(t, scanner, src)
	}
	labels := func(r *argumentRecordTracks) byte {
		t.Helper()
		arg, cookie, admission, header, known := r.views[argumentRecordTransfer].recordLabels()
		if !known {
			t.Fatal("unobserved label facts")
		}
		if r.views[argumentRecordWire] != (argumentRecordLabels{}) || r.views[argumentRecordNormalized] != (argumentRecordLabels{}) {
			t.Fatal("derived label contaminated raw or normalized facts")
		}
		var got byte
		if arg {
			got |= labelArgument
		}
		if cookie {
			got |= labelCookie
		}
		if admission {
			got |= labelAdmission
		}
		if header {
			got |= labelHeader
		}
		return got
	}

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
			b := []byte(src + ending)
			want := tc.roles
			if len(b) < 12 {
				want = 0
			}
			field := capture(b)
			got := labels(&field)
			if got != want {
				t.Errorf("%s suffix %q profiles=%x want=%x", tc.body, ending, got, want)
			}
			shared := field
			clear(b)
			capture([]byte("other"))
			if labels(&shared) != got || labels(&field) != got {
				t.Fatal("inconsistent shared label facts")
			}
		}
	}
	partial := capture([]byte("eyJmb28iOjF9%3D="))
	if labels(&partial) != 0 {
		t.Fatal("interior escaping accepted")
	}
}

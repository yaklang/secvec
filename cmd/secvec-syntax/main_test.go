package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/offline"
)

func frame(id uint32, label byte, raw []byte) []byte {
	h := make([]byte, 9, len(raw)+9)
	binary.BigEndian.PutUint32(h, id)
	h[4] = label
	binary.BigEndian.PutUint32(h[5:], uint32(len(raw)))
	return append(h, raw...)
}

func TestSyntaxCommandParity(t *testing.T) {
	const q = `<b title=\"Tea\">咖啡</b>\u0020\u2603`
	input := append(frame(27, 1, []byte(q)), frame(9, 0, nil)...)
	input = append(input, frame(15, 0, []byte{0x00, 0xff})...)
	if len(roleNames) != int(ragel.SyntaxRoles) {
		t.Fatal("roles")
	}
	v, err := offline.ParseLanguages("sql,html,javascript,css,xml,json,promql")
	if err != nil || v != ragel.SyntaxAll {
		t.Fatal("languages", v, err)
	}
	for _, n := range []string{"sql,", "expr", "sql,sql", ""} {
		if _, err := offline.ParseLanguages(n); err == nil {
			t.Fatal(n)
		}
	}
	var ref []observation
	for _, backend := range []string{"incremental", "stream", "pure"} {
		var out bytes.Buffer
		c := config{backend: backend, opts: ragel.SyntaxOptions{Languages: v, Field: ragel.FieldJSONString}, chunk: 1}
		if err := c.run(bytes.NewReader(input), &out); err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(out.Bytes(), []byte("Tea")) {
			t.Fatal("raw text disclosure")
		}
		dec := json.NewDecoder(&out)
		for i, id := range []uint32{27, 9, 15} {
			var got observation
			if err := dec.Decode(&got); err != nil {
				t.Fatal(err)
			}
			if got.ID != id || got.Summary == nil || got.Field == nil {
				t.Fatal(backend, id, "missing row")
			}
			if i == 0 && (got.SHA != digest([]byte(q)) || got.Field.Changes != 4 || got.Field.ErrorAt != -1) {
				t.Fatal("inconsistent digest or edits")
			}
			if i == 1 && (got.Summary.Bytes != 0 || got.Summary.Languages != 0 || got.Field.Mapped != 0) {
				t.Fatal("overhang")
			}
			if i == 2 && got.Field.ErrorAt != 0 {
				t.Fatal("raw control accepted")
			}
			if backend == "incremental" {
				ref = append(ref, got)
			} else if !reflect.DeepEqual(got.Summary, ref[i].Summary) || !reflect.DeepEqual(got.Field, ref[i].Field) {
				t.Fatal(backend, id, "summary or map differs")
			}
		}
		if dec.More() {
			t.Fatal("trailing rows")
		}
	}
}
func TestSyntaxRejectedFrames(t *testing.T) {
	for _, name := range []string{"incremental", "stream", "pure"} {
		c := config{backend: name, opts: ragel.SyntaxOptions{Languages: ragel.SyntaxSQL}, chunk: 3}
		for _, raw := range [][]byte{frame(8, 2, nil), {1, 2, 3}, frame(4, 0, []byte("tail"))[:11], {0, 0, 0, 8, 0, 255, 255, 255, 255}} {
			var out bytes.Buffer
			if err := c.run(bytes.NewReader(raw), &out); err == nil || out.Len() != 0 {
				t.Fatalf("%s accepted bad frame", name)
			}
		}
	}
}

func TestHTMLProjectionCoordinates(t *testing.T) {
	const raw = `<a onclick="privateCall%28%29" title="">read</a>`
	var ref *htmlProjection
	for _, backend := range []string{"incremental", "stream", "pure"} {
		c := config{backend: backend, opts: ragel.SyntaxOptions{Languages: ragel.SyntaxAll, Field: ragel.FieldPercent, HTMLAttributes: true}, chunk: 1}
		var out bytes.Buffer
		input := append(frame(1, 0, []byte(raw)), frame(2, 0, nil)...)
		if err := c.run(bytes.NewReader(input), &out); err != nil || bytes.Contains(out.Bytes(), []byte("privateCall")) {
			t.Fatal("invalid or exposed content", err)
		}
		var a, empty observation
		dec := json.NewDecoder(&out)
		if dec.Decode(&a) != nil || dec.Decode(&empty) != nil || a.HTML == nil || a.FieldHTML == nil ||
			len(a.HTML.Spans) != 2 || len(a.FieldHTML.Raw) != 2 || a.HTML.Spans[0].Calls != 0 ||
			empty.HTML == nil || empty.HTML.Seen != 0 || len(empty.HTML.Spans) != 0 {
			t.Fatal("stale or missing ranges")
		}
		x, y := a.FieldHTML.Raw[0], a.FieldHTML.Raw[1]
		if x == nil || y == nil || raw[x[0]:x[1]] != raw[:len(raw)-8] || raw[x[2]:x[3]] != "onclick" ||
			raw[x[4]:x[5]] != "privateCall%28%29" || x[4] != x[6] || x[5] != x[7] || y[4]|y[5]|y[6]|y[7] != 0 {
			t.Fatal("wrong coordinates", x, y)
		}
		if ref != nil && !reflect.DeepEqual(ref, a.FieldHTML) {
			t.Fatal("backend drift", backend)
		}
		ref = a.FieldHTML
		if backend != "incremental" && (a.NormHTML == nil || len(a.NormHTML.Raw) != 2 || a.NormHTML.Raw[0] == nil || *a.NormHTML.Raw[0] != *x) {
			t.Fatal("normalized", backend)
		}
	}
	a := &ragel.HTMLAttributeSet{Seen: 1, Count: 1}
	a.Spans[0] = ragel.HTMLAttributeSpan{TagFrom: 1, TagTo: 10, NameFrom: 2, NameTo: 4, From: 5, To: 8}
	p := projectHTML(a, func(i, j uint32) (uint32, uint32, bool) { return i, j, i != 1 })
	if len(p.Raw) != 1 || p.Raw[0] != nil {
		t.Fatal("split origin")
	}
}

func TestSQLProjectionCoordinates(t *testing.T) {
	const raw = "SELECT a=1 FROM t WHERE privatecolumn%3D2 AND c IS NOT NULL"
	var reference *sqlProjection
	for _, backend := range []string{"incremental", "stream", "pure"} {
		c := config{backend: backend, opts: ragel.SyntaxOptions{Languages: ragel.SyntaxSQL, Field: ragel.FieldPercent, SQLRelations: true}, chunk: 1}
		var out bytes.Buffer
		input := append(frame(1, 0, []byte(raw)), frame(2, 1, nil)...)
		if err := c.run(bytes.NewReader(input), &out); err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(out.Bytes(), []byte("privatecolumn")) {
			t.Fatal("source escaped")
		}
		dec := json.NewDecoder(&out)
		var a, empty observation
		if dec.Decode(&a) != nil || dec.Decode(&empty) != nil || a.SQL == nil || a.FieldSQL == nil || len(a.SQL.Comparisons) != 2 ||
			len(a.FieldSQL.Comparisons) != 3 || len(a.FieldSQL.Raw) != 3 || a.FieldSQL.Raw[1] == nil || empty.SQL == nil || len(empty.SQL.Scopes) != 0 || len(empty.SQL.Comparisons) != 0 {
			t.Fatalf("%s: missing or stale relation view", backend)
		}
		p := a.FieldSQL.Raw[1]
		if raw[p[0]:p[1]] != "privatecolumn" || raw[p[2]:p[3]] != "%3D" || raw[p[4]:p[5]] != "2" {
			t.Fatalf("bad raw mapping %v", p)
		}
		if reference == nil {
			reference = a.FieldSQL
		} else if !reflect.DeepEqual(reference, a.FieldSQL) {
			t.Fatal("relation parity")
		}
		if backend != "incremental" && (a.NormSQL == nil || len(a.NormSQL.Raw) != 3 || a.NormSQL.Raw[1] == nil || *a.NormSQL.Raw[1] != *p) {
			t.Fatal("normalized coordinates", backend)
		}
	}
}

func TestSQLProjectionRequiresSingleSource(t *testing.T) {
	v := &ragel.SQLRelations{ComparisonCount: 1}
	v.Comparisons[0] = ragel.SQLComparison{LeftStart: 1, LeftEnd: 2, OperatorStart: 3, OperatorEnd: 4, RightStart: 5, RightEnd: 6}
	p := projectSQL(v, func(i, j uint32) (uint32, uint32, bool) { return i, j, j <= 2 || i >= 3 })
	if len(p.Raw) != 1 || p.Raw[0] != nil {
		t.Fatal("joined two independent sources")
	}
}
func TestSyntaxEventLimit(t *testing.T) {
	c := config{backend: "incremental", opts: ragel.SyntaxOptions{Languages: ragel.SyntaxSQL}, chunk: 3, events: 2}
	var out bytes.Buffer
	if err := c.run(bytes.NewReader(frame(1, 0, []byte("select id, count(*) from catalog group by id"))), &out); err != nil {
		t.Fatal(err)
	}
	var a observation
	if err := json.Unmarshal(out.Bytes(), &a); err != nil || len(a.Events) != c.events || !a.Dropped || a.Summary.Events <= 2 {
		t.Fatal("event budget", err)
	}
}

//go:build minirehs_regions && secvec_accuracy_wip

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func TestReplayCookiePercent(t *testing.T) {
	for _, args := range [][]string{{"-cookie-percent"}, {"-mode", "payload", "-structure", "all", "-cookie-percent"}} {
		if _, err := parse(args, io.Discard); err == nil {
			t.Fatal("expected active HTTP observer")
		}
	}
	o, err := parse([]string{"-all-fields", "-structure", "all", "-cookie-percent", "-source-map"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	const req = "GET / HTTP/1.1\r\nCookie: prefs=a%20blue+sky\r\n\r\n"
	var buf bytes.Buffer
	if err := run(o, bytes.NewReader(framed(4, 0, req)), &buf); err != nil {
		t.Fatal(err)
	}
	var row httpRow
	if err := json.Unmarshal(buf.Bytes(), &row); err != nil || row.Candidates == nil {
		t.Fatal(err)
	}
	for _, c := range *row.Candidates {
		if c.Location == secvec.LocCookie && c.Component == "value" && c.Syntax != nil {
			a := c.Syntax
			if a.FieldView != secvec.StructureField || a.Processed[0] != uint32(len("a%20blue+sky")) || a.Processed[1] != uint32(len("a blue+sky")) {
				t.Fatal("cookie coordinates", a.Processed)
			}
			return
		}
	}
	t.Fatal("missing value")
}

func TestReplayInnerEvidence(t *testing.T) {
	for _, args := range [][]string{{"-inner-languages", "all"}, {"-structure", "all", "-inner-languages", "sql,sql"}, {"-mode", "payload", "-structure", "all", "-inner-languages", "unknown"}} {
		if _, err := parse(args, io.Discard); err == nil {
			t.Fatal("invalid options", args)
		}
	}
	const q = "SELECT code FROM private_table"
	const data = `{"query":"` + q + `"}`
	for _, mode := range []string{"payload", "http"} {
		for _, evidence := range []bool{false, true} {
			args := []string{"-mode", mode, "-structure", "all", "-inner-languages", "sql,json"}
			if evidence {
				args = append(args, "-structure-evidence")
			}
			raw, field, fragment := data, data, q
			if mode == "http" {
				field, fragment = url.PathEscape(data), url.PathEscape(q)
				raw = "GET /?query=" + field + " HTTP/1.1\r\n\r\n"
				args = append(args, "-all-fields", "-source-map")
			}
			o, err := parse(args, io.Discard)
			if err != nil {
				t.Fatal(err)
			}
			var buf bytes.Buffer
			if err = run(o, bytes.NewReader(framed(4, 1, raw)), &buf); err != nil || strings.Contains(buf.String(), "private_table") {
				t.Fatal("privacy", err)
			}
			var x *innerSyntax
			if mode == "http" {
				var r httpRow
				if err = json.Unmarshal(buf.Bytes(), &r); err != nil || r.Candidates == nil || r.Inner == nil || r.Inner.Matched != 1 || r.Inner.Retained != 1 {
					t.Fatal("fields", err, r.Inner)
				}
				for _, a := range *r.Candidates {
					if a.Location == secvec.LocQuery && a.Span != nil && a.Syntax != nil && raw[a.Span[0]:a.Span[1]] == field {
						x = a.Syntax.Inner
					}
				}
			} else {
				var r payloadRow
				if err = json.Unmarshal(buf.Bytes(), &r); err != nil || len(r.Spans) != 1 {
					t.Fatal("segments", err)
				}
				x = r.Spans[0].Inner
			}
			if x == nil || !x.Observed[x.Primary] || x.Languages[x.Primary] != uint8(ragel.SyntaxSQL) || x.Matched[x.Primary] != 1 || (len(x.Anchors) == 1) != evidence {
				t.Fatal(mode, x)
			}
			if evidence {
				a := x.Anchors[0]
				if a.Raw == nil || a.Kind != uint8(ragel.InnerJSONString) || a.Span[1]-a.Span[0] != uint32(len(q)) || field[a.Raw[0]:a.Raw[1]] != fragment {
					t.Fatal("nested interval", a)
				}
			}
		}
	}
}

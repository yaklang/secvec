package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"strings"
	"testing"

	"github.com/yaklang/secvec/internal/httpplan"
)

func TestRequestColumnViews(t *testing.T) {
	for _, tc := range []struct {
		line, target, record string
		ambiguous, unusual   bool
	}{
		{"GET /a HTTP/1.1", "/a", "/a", false, false},
		{"GET  /a HTTP/1.1", "/a", "/a", false, true},
		{"GET\t/a HTTP/1.1", "HTTP/1.1", "/a", true, true},
		{"GET /a\tHTTP/1.1", "/a\tHTTP/1.1", "/a", true, true},
		{"GET /a  HTTP/1.1", "/a ", "/a", true, true},
		{"GET /a b HTTP/1.1", "/a b", "", true, false},
		{"GET /a http/1.1", "/a http/1.1", "/a", true, false},
		{"GET /a HTTP/X", "/a", "", false, false},
		{"OTHER /a HTTP/1.1", "/a", "", false, false},
		{"GET /a", "/a", "", true, false},
		{"GET  ", "", "", true, false},
		{"", "", "", true, false},
	} {
		line := []byte(tc.line)
		var v ragel.StartLine
		httpplan.Start().Line(line, false, &v)
		_, target, _, _, _ := requestFields(line, &v)
		ambiguous := v.Ambiguous
		_, record, _, unusual, ok := splitFirstRequestLine(line)
		if string(target) != tc.target || string(record) != tc.record || ok != (tc.record != "") || ambiguous != tc.ambiguous || unusual != tc.unusual {
			t.Errorf("%q got target %q (ambiguous=%t) record %q (ok=%t unusual=%t)", tc.line, target, ambiguous, record, ok, unusual)
		}
	}
}

func TestWirePathLiteralViews(t *testing.T) {
	line := []byte("GET / HTTP/1.1")
	var v ragel.StartLine
	httpplan.Start().Line(line, false, &v)
	for _, tc := range []struct {
		path string
		want httpWireAlertKind
	}{
		{"/file.name", wireAlertNone},
		{"/file;edition=1", wireAlertNone},
		{"/file;ROLE=ADMIN", wireAlertHPP},
		{"/file%3Brole%3Dadmin", wireAlertHPP},
		{"/file%253Brole%253Dadmin", wireAlertNone},
		{"/file%00;role=admin", wireAlertSmuggling},
		{"/file%u002F", wireAlertSmuggling},
		{strings.Repeat("x", 1024-len("%3badmin=1")) + "%3badmin=1", wireAlertHPP},
		{strings.Repeat("x", 1025-len("%3badmin=1")) + "%3badmin=1", wireAlertNone},
		{strings.Repeat("x", 1025) + ";admin=1", wireAlertHPP},
	} {
		var b httpParamBatch
		raw := []byte(tc.path)
		normalizePathInto(raw, raw, tc.path, nil, &b)
		if got := inspectOuterRequestLineAndPath(&v, raw, b.wireIntegrity.path.facts.Seen); got != tc.want {
			t.Errorf("length %d got kind %d want %d", len(tc.path), got, tc.want)
		}
	}
}

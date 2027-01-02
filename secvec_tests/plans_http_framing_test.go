package secvec_tests

import (
	"testing"

	"github.com/yaklang/secvec/plans"
)

func TestAbsoluteHTTPQueryBoundary(t *testing.T) {
	for _, tc := range []struct {
		target, path, query string
	}{
		{"https://store.example", "/", ""},
		{"https://store.example?return=/my/account&x=2", "/", "return=/my/account&x=2"},
		{"http://[::1]:8080?next=https://store.example/a", "/", "next=https://store.example/a"},
		{"http://store.example/shop?q=/", "/shop", "q=/"},
		{"/shop?next=https://store.example/a", "/shop", "next=https://store.example/a"},
		{"*", "*", ""},
		{"store.example:443", "store.example:443", ""},
	} {
		line := []byte("GET " + tc.target + " HTTP/1.1")
		var v plans.StartLine
		plans.Start().Line(line, false, &v)
		_, _, path, query, _ := v.RequestFields(line)
		if string(path) != tc.path || string(query) != tc.query {
			t.Errorf("target %q gave %q and %q", tc.target, path, query)
		}
	}
}

func TestHTTPAmbiguousTarget(t *testing.T) {
	for _, tc := range []struct {
		line, target string
		ambiguous    bool
	}{
		{"GET /hello?q=red%20blue HTTP/1.1", "/hello?q=red%20blue", false},
		{"GET /hello?q=red blue&a=1 HTTP/1.1", "/hello?q=red blue&a=1", true},
		{"GET /hello?q=red blue", "/hello?q=red blue", true},
		{"GET /hello", "/hello", true},
		{"/hello", "/hello", true},
	} {
		line := []byte(tc.line)
		var v plans.StartLine
		plans.Start().Line(line, false, &v)
		_, target, _, _, _ := v.RequestFields(line)
		ambiguous := v.Ambiguous
		if string(target) != tc.target || ambiguous != tc.ambiguous {
			t.Errorf("line %q gave %q (ambiguous %v)", tc.line, target, ambiguous)
		}
	}
}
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
		var v plans.StartLine
		plans.Start().Line(line, false, &v)
		_, target, _, _, _ := v.RequestFields(line)
		ambiguous := v.Ambiguous
		var record []byte
		ok := v.RecordValid
		unusual := ok && v.Unusual
		if ok {
			record = line[v.Record.Start:v.Record.End]
		}
		if string(target) != tc.target || string(record) != tc.record || ok != (tc.record != "") || ambiguous != tc.ambiguous || unusual != tc.unusual {
			t.Errorf("%q got target %q (ambiguous=%t) record %q (ok=%t unusual=%t)", tc.line, target, ambiguous, record, ok, unusual)
		}
	}
}

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"testing"

	"github.com/yaklang/secvec/internal/httpplan"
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
		var v ragel.StartLine
		httpplan.Start().Line(line, false, &v)
		_, _, path, query, _ := requestFields(line, &v)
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
		var v ragel.StartLine
		httpplan.Start().Line(line, false, &v)
		_, target, _, _, _ := requestFields(line, &v)
		ambiguous := v.Ambiguous
		if string(target) != tc.target || ambiguous != tc.ambiguous {
			t.Errorf("line %q gave %q (ambiguous %v)", tc.line, target, ambiguous)
		}
	}
}

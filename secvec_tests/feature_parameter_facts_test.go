package secvec_tests

import (
	sv "github.com/yaklang/secvec"
	"math"
	"strings"
	"testing"
)

func TestHTTPParamFactsDetached(t *testing.T) {
	var w sv.FlowWorkspace
	var empty sv.HTTPParamFacts
	sentinel := sv.HTTPParamVector{1}
	if empty.ProjectInto(&sentinel) || sentinel[0] != 1 {
		t.Fatal("missing context changed the vector")
	}
	var compared int
	for _, fixture := range []string{
		"GET /docs/17/INDEX?name%2Flabel=15&Empty=&empty&n=0&n=red&n=10 HTTP/1.1\r\nHost: test.invalid\r\nCookie: lang=en; lang=fr; display=two words\r\n\r\n",
		"GET /Ångström/b?q=baz&note=" + strings.Repeat("book ", 1200) + " HTTP/1.1\r\nHost: test.invalid\r\n\r\n",
		"POST /form HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nfirst%20last=9&note=red+blue&q=one%20two&key=5",
		"POST /rows/2025 HTTP/1.1\r\nContent-Type: application/json\r\n\r\n" + `{"items":[{"id":1,"note":"green"},{"id":"one","note":"blue"}],"n":3}`,
		"GET /bulk?" + strings.Repeat("id=3&ID=a&title=abc%20def&", 130) + "z=0 HTTP/1.1\r\nHost: test.invalid\r\n\r\n",
		"POST /broken HTTP/1.1\r\nContent-Type: application/json\r\n\r\n" + `{"a":7,"b":"open`,
		"GET / HTTP/1.1\r\n\r\n",
	} {
		for _, model := range []bool{false, true} {
			plain, snap := sv.DissectHTTPParamsInto, sv.DissectHTTPParamsWithFacts
			if model {
				plain, snap = sv.DissectHTTPModelParamsInto, sv.DissectHTTPModelParamsWithFacts
			}
			src := []byte(fixture)
			_, gold := plain(src, nil, nil)
			fd, rows, obs := snap(src, nil, &w)
			if len(fd.Params) != len(rows) || len(rows) != len(obs) || len(obs) != len(gold) {
				t.Fatalf("model %t count %d/%d/%d", model, len(rows), len(obs), len(gold))
			}
			save := append([]sv.HTTPParamFacts(nil), obs...)
			clear(src)
			clear(rows)
			clear(fd.Params)
			_, _, _ = snap([]byte("GET /?again=2 HTTP/1.1\r\n\r\n"), nil, &w)
			for i := len(save) - 1; i >= 0; i-- {
				var got sv.HTTPParamVector
				if n, ok := save[i].Index(); !ok || n != i || !save[i].ProjectInto(&got) {
					t.Fatalf("model=%t unavailable or reordered %d/%d", model, i, len(save))
				}
				for d, x := range got {
					if math.Float32bits(x) != math.Float32bits(gold[i][d]) {
						t.Fatalf("model %t field %d dim %d", model, i, d)
					}
				}
				compared++
			}
		}
	}
	if compared < 100 {
		t.Fatal("overflow coverage missing")
	}
}

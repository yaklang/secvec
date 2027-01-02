package secvec_tests

import (
	"math"
	"strings"
	"testing"

	sv "github.com/yaklang/secvec"
)

func TestHTTPTransactionCapture(t *testing.T) {
	requests := []string{
		"",
		"GET / HTTP/1.1\r\n\r\n",
		"PUT /item/7?key%2Bname=a+b&Limit=1000&label=red HTTP/1.1\r\nHost: example.test\r\nCookie: theme=blue; theme=red\r\n\r\n",
		"POST /items HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n" + strings.Repeat("i=12&j=33&title=blue+sky&", 40) + "rows=2000",
		"POST /form HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n<article class=\"book\">memo</article>",
		"POST /items HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{\"items\":[{\"id\":7},{\"n\":8}],\"note\":\"Spring\"}",
		"POST /doc HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{\"q\":\"blue\",\"s\":[\"end",
	}
	replies := []string{
		"",
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"v\":[1,2],\"name\":\"test\"}",
		"HTTP/1.1 401 Test\r\nWWW-Authenticate: example\r\nLocation: /login\r\n\r\n",
		"HTTP/1.1 302 Test\r\nLocation: /login\r\nWWW-Authenticate: example\r\n\r\n",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\n<html>\r\n0\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: text/csv\r\nContent-Disposition: attachment; filename=\"notes.csv\"\r\n\r\n" + strings.Repeat("n,title\n1,short\n2,other\n3,one\n", 64),
	}
	var w sv.FlowWorkspace
	var absent sv.HTTPFlowFacts
	sentinel := sv.PVec2x{3}
	if absent.ProjectInto(&sentinel) || absent.ProjectAllInto(&sentinel, nil) || sentinel[0] != 3 {
		t.Fatal("missing observation accepted")
	}
	equal := func(i, j int, kind string, a, b []float32) {
		t.Helper()
		for d, v := range a {
			if math.Float32bits(v) != math.Float32bits(b[d]) {
				t.Fatalf("request %d response %d %s D%d =%08x want %08x", i, j, kind, d, math.Float32bits(v), math.Float32bits(b[d]))
			}
		}
	}
	for i, req := range requests {
		for j, resp := range replies {
			for _, trained := range []bool{false, true} {
				oracle, observe := sv.DissectHTTPParamsInto, sv.DissectHTTPWithFacts
				if trained {
					oracle, observe = sv.DissectHTTPModelParamsInto, sv.DissectHTTPModelWithFacts
				}
				meta := sv.FlowMeta{LatencyMs: float64(120 + j)}
				w.Meta = meta
				gold, params := oracle([]byte(req), []byte(resp), &sv.FlowWorkspace{Meta: meta})
				q, r := []byte(req), []byte(resp)
				fd, p, f := observe(q, r, &w)
				equal(i, j, "live", fd.Vec2x[:], gold.Vec2x[:])
				if f.FieldCount() != len(params) || len(p) != len(gold.Params) || len(p) != len(params) {
					t.Fatal("incomplete slots")
				}
				saved := f.Capture()
				clear(q)
				clear(r)
				clear(p)
				clear(fd.Params)
				*fd = sv.FlowDissection{}
				w.Meta = sv.FlowMeta{}
				_, _, _ = observe([]byte("GET /new?color=red HTTP/1.1\r\n\r\n"), nil, &w)
				out := make([]sv.PVec2x, len(params))
				var whole, alt sv.PVec2x
				if !saved.ProjectInto(&whole) || !saved.ProjectAllInto(&alt, out) {
					t.Fatal("false absence")
				}
				equal(i, j, "transaction", whole[:], gold.Vec2x[:])
				equal(i, j, "aggregate", alt[:64], gold.AggPayloadVec[:])
				equal(i, j, "combined", alt[:], whole[:])
				for k := range out {
					equal(i, j, "slot", out[k][:], gold.Params[k].Vec2x[:])
					equal(i, j, "slot prefix", out[k][:64], gold.Params[k].Vec[:])
					facts, ok := saved.Parameter(k)
					var param sv.HTTPParamVector
					if !ok || !facts.ProjectInto(&param) {
						t.Fatal("lost parameter")
					}
					equal(i, j, "parameter", param[:], params[k][:])
				}
				if len(out) > 0 {
					out[0][0] = 13
					if saved.ProjectAllInto(&sentinel, out[:len(out)-1]) || sentinel[0] != 3 || out[0][0] != 13 {
						t.Fatal("short output partially written")
					}
				}
			}
		}
	}
}

func TestHTTPTransactionProjectionAllocs(t *testing.T) {
	_, _, f := sv.DissectHTTPModelWithFacts([]byte("GET /?x=7&y=5&title=blue HTTP/1.1\r\n\r\n"), nil, nil)
	saved := f.Capture()
	dst := make([]sv.PVec2x, saved.FieldCount())
	var v sv.PVec2x
	if a := testing.AllocsPerRun(50, func() {
		if !saved.ProjectAllInto(&v, dst) {
			panic("projection failed")
		}
	}); a != 0 {
		t.Fatalf("%v allocations", a)
	}
}

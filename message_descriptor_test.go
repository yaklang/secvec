package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/secvec/morpheme"
)

func TestMessageDescriptorEvents(t *testing.T) {
	const pairs = `[["Content-Length","14"],["X-Unit","byte"],["content-length",27]]`
	const fields = `{"content-length":-27}`
	const msg = `{"headers":` + pairs + `,"body":"sample"}`
	for _, v := range []string{
		msg,
		`{"request":{"body":"sample","headers":` + fields + `}}`,
		`{"body":"","headers":{"content-length":"14","Content-Length":"27"}}`,
		`{"headers":[["CONTENT-LENGTH","-27"]],"body":"sample"}`,
	} {
		w := morpheme.NewWorkspace()
		for i := 1; i < len(v); i++ {
			for _, gap := range []bool{false, true} {
				w.Reset(morpheme.DefaultConfig())
				w.FeedChunk([]byte(v[:i]))
				if gap {
					w.InsertTransportBoundary()
				}
				w.FeedChunk([]byte(v[i:]))
				w.Finish()
				d := recordConflict(w)
				if gap {
					if d.recover {
						t.Fatalf("joined records at %d", i)
					}
					continue
				}
				if !d.recover || !d.contextual || d.family != ClassHTTPSmuggling || d.end <= d.start || int(d.end) > len(v) || !strings.Contains(v[d.start:d.end], "27") {
					t.Fatalf("split %d for %s got %+v", i, v, d)
				}
			}
		}
	}
	var o islandObserver
	for _, v := range []string{
		`{"request":{"headers":` + fields + `},"body":"here"}`,
		`{"headers":` + fields + `,"request":{"body":"here"}}`,
		`{"data":` + msg + `}`,
		`{"body":"demo","headers":[["Content-Length","014"],["CONTENT-LENGTH",14]]}`,
		`{"body":"demo","headers":[["Content-Length",12],["length",-14]]}`,
		`{"headers":` + pairs + `}`,
		`{"headers":[["Content-Length"],["count",-27]],"body":"sample"}`,
		`{"headers":[["Content-Length",-27,13]],"body":"sample"}`,
		`{"headers":[["Content-Length",-27],["Other"]],"body":"sample"}`,
		`{"headers":[["Content-Length",-27],[]],"body":"sample"}`,
		`{"headers":[["Content-Length",-27],null],"body":"sample"}`,
		`{"headers":[["Content-Length",-27],["Other",null]],"body":"sample"}`,
		`{"headers":{"content-length":-27,"Other":false},"body":"sample"}`,
		`{"headers":[["Content-Length",[-27]]],"body":"sample"}`,
		`{"headers":{"content-length":"-27kb"},"body":"sample"}`,
		`{"headers":{"content-length":"-99999999999999999999999"},"body":"sample"}`,
		`{"headers":{"content-length":-27.3},"body":"sample"}`,
		`{"content-length":-27,"body":"sample"}`,
		`{"headers":` + pairs + `,"body":false}`,
		`{"headers":` + pairs + `,"body":"sample","body":"sample"}`,
		msg + " extra", msg + msg, msg[:len(msg)-1],
	} {
		if d := recordConflict(o.read([]byte(v), morpheme.ModePayload)); d.family == ClassHTTPSmuggling {
			t.Errorf("unexpected descriptor for %s", v)
		}
	}
	const prior = `{"n":1,"n":2,"headers":` + pairs + `,"body":"text"}`
	if d := recordConflict(o.read([]byte(prior), morpheme.ModePayload)); d.family != ClassJSONParser || prior[d.start:d.end] != "2" {
		t.Error("lost original scalar conflict", d)
	}
}

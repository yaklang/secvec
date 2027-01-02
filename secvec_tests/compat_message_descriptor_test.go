package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/secvec"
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
				d := assessEvidence(t, secvec.IslandRecordConflict, w)
				if gap {
					if d.Recovered {
						t.Fatalf("joined records at %d", i)
					}
					continue
				}
				if !d.Recovered || !d.Contextual || d.Family != secvec.ClassHTTPSmuggling || d.RawEnd <= d.RawStart || int(d.RawEnd) > len(v) || !strings.Contains(v[d.RawStart:d.RawEnd], "27") {
					t.Fatalf("split %d for %s got %+v", i, v, d)
				}
			}
		}
	}
	o := morpheme.NewWorkspace()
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
		if d := assessEvidence(t, secvec.IslandRecordConflict, reduceEvidenceField(o, []byte(v), morpheme.ModePayload, morpheme.FieldRequest{})); d.Family == secvec.ClassHTTPSmuggling {
			t.Errorf("unexpected descriptor for %s", v)
		}
	}
	const prior = `{"n":1,"n":2,"headers":` + pairs + `,"body":"text"}`
	if d := assessEvidence(t, secvec.IslandRecordConflict, reduceEvidenceField(o, []byte(prior), morpheme.ModePayload, morpheme.FieldRequest{})); d.Family != secvec.ClassJSONParser || prior[d.RawStart:d.RawEnd] != "2" {
		t.Error("lost original scalar conflict", d)
	}
}

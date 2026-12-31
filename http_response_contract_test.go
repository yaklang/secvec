package secvec

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

func TestCommittedResponseInterval(t *testing.T) {
	const h = "HTTP/1.1 200 OK\r\n"
	rows := []struct {
		src                   string
		slot                  int
		partial, sampled, gap bool
	}{
		{h + "Content-Type: text/plain\r\n\r\nSQLSTATE[", 0, false, false, false},
		{h + "Set-Cookie: theme=light; Path=/; Secure\r\nContent-Length: 0\r\n\r\n", -1, false, false, false},
		{h + "Set-Cookie: theme=api_secret; Path=/\r\n\r\nnothing here", -1, false, false, false},
		{h + "Content-Type: application/json\r\n\r\n" + `{"data":{"private_key":null}}`, 1, false, false, false},
		{h + "Content-Type: text/html\r\n\r\n<title> Index of /</title>", 2, false, false, false},
		{h + "Transfer-Encoding: chunked\r\n\r\n3\r\nsql\r\n6\r\nstate[\r\n0\r\nTrace: api_secret\r\n\r\n", 0, false, false, true},
		{h + "Content-Length: 200\r\n\r\nSQLSTATE[", 0, true, false, false},
		{h + "\r\n" + strings.Repeat("x", plans.ResponseSampleBytes) + "SQLSTATE[", -1, false, true, false},
	}
	var f FieldSession
	for i, r := range rows {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			var baseline ResponseObservation
			for j, step := range []int{len(r.src), 1, 7, 27} {
				raw := []byte(r.src)
				if err := f.ResetHTTP(plans.FlowResponse, 17, func(FieldResult) {}); err != nil {
					t.Fatal(err)
				}
				for len(raw) > 0 {
					n := min(step, len(raw))
					if used, err := f.Feed(raw[:n], n == len(raw)); used != n || err != nil {
						t.Fatalf("feed %d/%d %v", used, n, err)
					}
					clear(raw[:n])
					raw = raw[n:]
				}
				obs := f.ResponseObservation()
				if j == 0 {
					baseline = obs
				} else if !reflect.DeepEqual(obs, baseline) {
					t.Fatalf("response depends on chunk size %d", step)
				}
				if obs.Sampled != r.sampled || obs.Incomplete != r.partial || obs.Discontinuous != r.gap {
					t.Fatalf("state partial=%t sampled=%t gap=%t status=%d", obs.Incomplete, obs.Sampled, obs.Discontinuous, obs.Status)
				}
				if obs.Observed > plans.ResponseSampleBytes || (r.partial && obs.Status&ragel.Partial == 0) {
					t.Fatal("invalid coverage")
				}
				for k, v := range obs.column.slots {
					if (v != 0) != (k == r.slot) {
						t.Fatalf("slot=%d counts=%v", r.slot, obs.column.slots)
					}
				}
				if err := f.ResetHTTP(plans.FlowRequest, 0, func(FieldResult) {}); err != nil {
					t.Fatal(err)
				}
				if _, err := f.Feed([]byte("GET / HTTP/1.1\r\n\r\n"), true); err != nil {
					t.Fatal(err)
				}
				if f.ResponseObservation().Bytes != 0 {
					t.Fatal("response crossed into request")
				}
				p := httpProtocolFacts{}
				p.commitResponse(&obs, nil)
				if p.response.body.hits != baseline.column.slots {
					t.Fatal("reused workspace changed detached result")
				}
			}
		})
	}
}

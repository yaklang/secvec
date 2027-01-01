//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"reflect"
	"testing"

	sv "github.com/yaklang/secvec"
)

// Physical body syntax is useful to the model even when the outer content
// type cannot grant the fields upload roles. A recovered opening still
// carries its own integrity issue.
func TestEmbeddedPartOwnership(t *testing.T) {
	const body = "--paper\r\nContent-Disposition: form-data; name=\"note\"; filename=\"fig.txt\"\r\n\r\nblue sky\r\n--paper--\r\n"
	x := detector(t)
	outer := post("text/plain; charset=utf-8", body)
	embedded := x.run(t, outer)
	if !embedded.Incomplete || embedded.Alert || embedded.Regions.Stats.Issues&sv.HTTPMultipartFraming == 0 {
		t.Fatalf("embedded framing: incomplete=%t alert=%t issues=%v", embedded.Incomplete, embedded.Alert, embedded.Regions.Stats.Issues)
	}
	if len(x.trace) != 2 {
		t.Fatalf("embedded fields=%d", len(x.trace))
	}
	for i, f := range x.trace {
		if f.Location != sv.LocBody || f.Container != "text" || f.PositionRole != "" {
			t.Fatalf("embedded field %d: container=%q role=%q", i, f.Container, f.PositionRole)
		}
	}
	declared := x.run(t, post("multipart/form-data; boundary=paper", body))
	if declared.Incomplete || declared.Alert || len(x.trace) != 2 || x.trace[0].PositionRole != "filename" || x.trace[1].PositionRole != "file_content" {
		t.Fatal("declared field roles not restored")
	}
	again := x.run(t, outer)
	fresh := detector(t)
	if !reflect.DeepEqual(again, fresh.run(t, outer)) || !reflect.DeepEqual(x.trace, fresh.trace) {
		t.Fatal("ownership depended on prior message")
	}
}

func TestSharedDirectiveRank(t *testing.T) {
	x := detector(t)
	x.w.SetFramingOptions(sv.HTTPFramingOptions{WireMessage: true})
	for _, key := range []string{"note", "text", "prompt", "user_prompt", "note"} {
		for _, val := range []string{"hello world", "hello+world", "large%20blue%20kite"} {
			r, err := x.d.DetectInto([]byte(post(formType, key+"="+val)), x.c, nil, x.w)
			if err != nil || r.Incomplete || r.Alert || x.w.ProjectionStats().Fields != 1 {
				t.Fatalf("%s: err=%v incomplete=%t alert=%t committed=%d", key, err, r.Incomplete, r.Alert, x.w.ProjectionStats().Fields)
			}
			ranked := key != "note"
			if ranked != (len(r.Regions.Fields) == 1) || ranked != (r.RequestTrees > 0) {
				t.Fatalf("%s: selected=%d trees=%d", key, len(r.Regions.Fields), r.RequestTrees)
			}
		}
	}
}

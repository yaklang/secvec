//go:build minirehs_regions && secvec_vector_expanded && secvec_facts_contract

package secvec_tests

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"testing"

	sv "github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
)

// WCP physical-field replay. A separate 94ab1ff/1436989 process computed
// EmbedPayload4x for each transport-decoded spelling (standard URL and JSON
// decoders in the offline harness). The digest includes part, request and
// field ordinals, semantic width, view, and every float32 bit in order.
// This reference is independent of the HTTP packet model reference.
func TestTextFieldsWCP(t *testing.T) {
	root := os.Getenv("SECVEC_CORPUS")
	panels := expandedManifest(t, root, "http-all.jsonl", "569c41b48496f4e5bb3d0ecbb2581c04322507087f810a7226f19b74c961249f")
	plan, err := sv.CompileTextFields(
		plans.FlowCookieName, plans.FlowCookieValue, plans.FlowQueryName, plans.FlowQueryValue,
		plans.FlowFormName, plans.FlowFormValue, plans.FlowJSONName, plans.FlowJSONString, plans.FlowJSONLiteral,
		plans.FlowPartHeader, plans.FlowPartData, plans.FlowSetCookieName, plans.FlowSetCookieValue, plans.FlowBody,
	)
	if err != nil {
		t.Fatal(err)
	}
	var s sv.FieldSession
	var dst sv.PayloadObservation
	var states [6]int
	var record [20 + 4*256]byte
	var ordinal, events, complete, dropped, wire int
	prev := -1
	h := sha256.New()
	take := func(f sv.FieldActionFacts) {
		if prev != -1 {
			t.Fatal("duplicate action", ordinal, f.Identity.Ordinal)
		}
		if dst.Capture(f) {
			if f.State != sv.FieldReady {
				t.Fatal("undecided projection", ordinal)
			}
			prev = f.Identity.Ordinal
		}
	}
	emit := func(f sv.FieldResult) {
		events++
		states[f.State]++
		if f.State != sv.FieldReady {
			if prev != -1 {
				t.Fatal("unexpected output", ordinal, prev)
			}
			return
		}
		if prev != f.Identity.Ordinal {
			t.Fatal("missing or stale observation", ordinal, prev)
		}
		prev = -1
		v, ok := dst.Vector4x()
		actual, ready := f.Vector4x()
		if !ok || !ready {
			t.Fatal("incomplete wide vector", ordinal, f.Identity.Ordinal)
		}
		complete++
		for k, x := range [...]int{int(f.Identity.Part), ordinal, f.Identity.Ordinal, f.Spelling.SourceWidth, int(f.View)} {
			binary.LittleEndian.PutUint32(record[4*k:], uint32(x))
		}
		for k, x := range v {
			bits := math.Float32bits(x)
			if bits != math.Float32bits(actual[k]) {
				t.Fatal("detached mismatch", ordinal, f.Identity.Ordinal, k)
			}
			binary.LittleEndian.PutUint32(record[20+4*k:], bits)
		}
		h.Write(record[:])
	}
	for _, p := range panels {
		if p.Name != "frames__wcp" {
			continue
		}
		expandedRows(t, root, p, func(i int, key [32]byte, raw, ref []byte) {
			if err := s.ResetTextFacts(plan, plans.FlowRequest, 0, emit); err != nil {
				t.Fatal(err)
			}
			if err := s.ObserveActions(take); err != nil {
				t.Fatal(err)
			}
			if n, err := s.Feed(raw, true); n != len(raw) || err != nil || !s.Coverage().Done || prev != -1 {
				t.Fatal(i, n, err)
			}
			wire += s.Coverage().WireBytes
			dropped += s.Coverage().Flow.Dropped
			ordinal++
		})
	}
	digest := fmt.Sprintf("%x", h.Sum(nil))
	t.Logf("messages=%d bytes=%d fields=%d states=%v sampled=%d dropped=%d digest=%s", ordinal, wire, events, states, complete, dropped, digest)
	if ordinal != 20000 || wire != 48863111 || events != 1086532 || states != [6]int{400102, 5284, 2087, 0, 612222, 66837} || complete != 612222 || dropped != 52467 || digest != "b3dad9e610f16a90478b6a4b01973b1b64ca754fbb3a166e8d2b475f9853ae77" {
		t.Fatal("WCP field coverage, order or model inputs changed")
	}
}

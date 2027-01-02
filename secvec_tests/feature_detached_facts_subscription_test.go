//go:build secvec_vector_expanded && secvec_facts_contract

package secvec_tests

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	sv "github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
)

// Acceptance for one shared production subscription. Do not replace the
// projection below with FieldResult.Vector: that reads a precomputed vector.
// Rebuild every width from private, owned observations. No model row or
// borrowed field is retained by the test after the commit callback.
func TestDetachedFactsSharedSubscription(t *testing.T) {
	root := os.Getenv("SECVEC_CORPUS")
	panels := expandedManifest(t, root, "payload-all.jsonl", "7c5576ea158eaf864841238aa8796175c26a0c70419717c715cca542decf6fb8")
	ref := expandedOpen(t, root, expandedDir+"/detached-v1/content.zst")
	h := sha256.New()
	var s sv.FieldSession
	type item struct {
		model         sv.PayloadObservation
		start, end    int
		modelCaptured bool
		content       sv.ContentObservation
		captured      bool
		view          ragel.GrammarView
		row           int
		payload       [1024]byte
		contentRef    [600]byte
		calls, fields int
	}
	var pending [8]item
	var active *item
	capture := func(f sv.FieldActionFacts) {
		active.calls++
		active.captured = f.HasSource && active.content.Capture(f.Source, sv.ContentDecodeLimit)
		active.modelCaptured = active.model.Capture(f)
	}
	commit := func(f sv.FieldResult) {
		active.fields++
		active.start, active.end = f.Facts.RawStart, f.Facts.RawEnd
		active.view = f.View
	}
	total, identity, actions, contentMissing, contentDiff := 0, 0, 0, 0, 0
	var modelMissing, modelDiff [3]int
	var sourceStarts, sourceBytes int
	for _, p := range panels {
		t.Run(p.Name, func(st *testing.T) {
			n := 0
			missingBefore, diffBefore, noContentBefore := modelMissing, modelDiff, contentMissing
			captureFailed := 0
			flush := func() {
				// Drop the callbacks and their borrowed action workspace. No reader is
				// passed to either projection. Raw spelling is already destroyed.
				active = nil
				if err := s.Reset(plans.FlowPayload, 0, func(sv.FieldResult) {}); err != nil {
					st.Fatal(err)
				}
				if _, err := s.Feed([]byte("next independent record"), true); err != nil {
					st.Fatal(err)
				}
				for j := n - 1; j >= 0; j-- {
					v := &pending[j]
					if v.calls != 1 {
						actions++
					}
					if !v.captured {
						captureFailed++
					}
					if !v.captured || v.content.Views().Raw.Mode != sv.ContentDetailed {
						contentMissing++
					} else if got := detachedContentWords(&v.content); !bytes.Equal(got[:], v.contentRef[32:]) {
						contentDiff++
					}
					lo, hi, _, ok := v.model.Origin()
					if !ok || lo != v.start || hi != v.end {
						identity++
					}
					a, okA := v.model.Vector64()
					b, okB := v.model.Vector()
					c, okC := v.model.Vector4x()
					ready := [3]bool{okA, okB, okC}
					for lane, row := range [3][]float32{a[:], b[:], c[:]} {
						if !v.modelCaptured || !ready[lane] {
							modelMissing[lane]++
						} else if dim := expandedDiff(row, v.payload[:]); dim != -1 {
							if modelDiff[lane]-diffBefore[lane] < 3 {
								st.Logf("row=%d width=%d first_delta=%d view=%d", v.row, len(row), dim, v.view)
							}
							modelDiff[lane]++
						}
					}
				}
				n = 0
			}
			expandedRows(st, root, p, func(i int, key [32]byte, raw, payload []byte) {
				active = &pending[n]
				*active = item{row: i}
				copy(active.payload[:], payload)
				if _, err := io.ReadFull(ref, active.contentRef[:]); err != nil {
					st.Fatal(err)
				}
				if !bytes.Equal(active.contentRef[:32], key[:]) {
					st.Fatal(i, "content row mismatch")
				}
				h.Write(active.contentRef[:])
				if err := s.ResetPayloadFacts(19, commit); err != nil {
					st.Fatal(err)
				}
				if err := s.ObserveActions(capture); err != nil {
					st.Fatal(err)
				}
				cut := i % (len(raw) + 1)
				if cut > 0 {
					if k, err := s.Feed(raw[:cut], false); err != nil || k != cut {
						st.Fatal(i, "prefix")
					}
					clear(raw[:cut])
				}
				k, err := s.Feed(raw[cut:], true)
				clear(raw)
				if err != nil || k != len(raw)-cut || !s.Coverage().Done || active.fields != 1 || active.start != 19 || active.end != 19+len(raw) {
					identity++
				}
				flow := s.Coverage().Flow
				sourceStarts += flow.SourceStarts
				sourceBytes += flow.SourceBytes
				n++
				total++
				if n == len(pending) {
					flush()
				}
			})
			if n > 0 {
				flush()
			}
			if missingBefore != modelMissing || diffBefore != modelDiff || noContentBefore != contentMissing {
				st.Errorf("rows=%d no_capture=%d content_not_detailed=%d cumulative_missing=%v cumulative_diff=%v", p.Rows, captureFailed, contentMissing-noContentBefore-captureFailed, modelMissing, modelDiff)
			}
		})
	}
	t.Logf("total=%d identity=%d action_count_errors=%d detailed_content_missing=%d content_diff=%d missing_64_128_256=%v diff_64_128_256=%v source_starts=%d source_bytes=%d", total, identity, actions, contentMissing, contentDiff, modelMissing, modelDiff, sourceStarts, sourceBytes)
	if total != 948157 || identity+actions+contentMissing+contentDiff != 0 || modelMissing != [3]int{} || modelDiff != [3]int{} {
		t.Error("incomplete detached production projection")
	}
	if got := fmt.Sprintf("%x", h.Sum(nil)); got != "3cf9f076913135bf76cb15c210a9f9ff78e3f6fbef034d4cf6192cfb9551dbe1" {
		t.Fatal("reference digest mismatch")
	}
}

//go:build minirehs_regions

package secvec_tests

import (
	"fmt"
	"slices"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	sv "github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
)

// Retain only detached results. In particular, the first chunk is already
// gone when a field crossing the cut is committed.
func lifecycleExtRead(t *testing.T, s *sv.FieldSession, kind ragel.FlowKind, base int, msg string, cut int) ([]sv.FieldResult, sv.FieldContext) {
	t.Helper()
	var rows []sv.FieldResult
	if err := s.Reset(kind, base, func(r sv.FieldResult) { rows = append(rows, r) }); err != nil {
		t.Fatalf("reset failed: %T", err)
	}
	b := []byte(msg)
	feed := func(chunk []byte, final bool) {
		t.Helper()
		n, err := s.Feed(chunk, final)
		clear(chunk)
		if err != nil || n != len(chunk) {
			t.Fatalf("consumed %d of %d bytes, error %T", n, len(chunk), err)
		}
	}
	feed(b[:cut], false)
	mid := s.Context()
	feed(b[cut:], true)
	c := s.Coverage()
	if !c.TransportComplete() || c.WireBytes != len(msg) || c.Fields != len(rows) {
		t.Fatalf("transport status %d, bytes %d/%d, fields %d/%d", c.Status, c.WireBytes, len(msg), c.Fields, len(rows))
	}
	for i := range rows {
		if id := rows[i].Identity; id.Input != kind || id.Ordinal != i {
			t.Fatalf("occurrence %d has input %d ordinal %d", i, id.Input, id.Ordinal)
		}
	}
	return rows, mid
}

func lifecycleExtAt(t *testing.T, rows []sv.FieldResult, start, size int, part ragel.FlowPart, role ragel.Role) *sv.FieldResult {
	t.Helper()
	var found *sv.FieldResult
	for i := range rows {
		r := &rows[i]
		if r.Identity.Part != part || r.Facts.RawStart != start {
			continue
		}
		if found != nil || r.Role != role || r.Facts.RawEnd != start+size || r.Identity.Discontinuous {
			t.Fatalf("duplicate or misattributed part %d at [%d,%d)", part, start, start+size)
		}
		// A shared numerical prefix must not transplant the donor's envelope.
		// Dictionary constants carry their vector separately from Projection.
		if r.State == sv.FieldReady || r.State == sv.FieldPartial {
			if p := &r.Projection; p.RawStart != start || p.RawEnd != start+size || p.View != r.View {
				t.Fatalf("projection of occurrence %d points to [%d,%d) view %d, want [%d,%d) view %d",
					r.Identity.Ordinal, p.RawStart, p.RawEnd, p.View, start, start+size, r.View)
			}
		}
		found = r
	}
	if found == nil {
		t.Fatalf("missing part %d at [%d,%d)", part, start, start+size)
	}
	return found
}

func TestFieldLifecycleExtHeaderContext(t *testing.T) {
	const base = 71
	const head = "GET / HTTP/1.1\r\n"
	const media = "application/json"
	const pair = "Accept: " + media + "\r\nCookie: n=47\r\n"
	const prefix = head + pair + "Other: " + media + "\r\n"
	var s sv.FieldSession
	req, mid := lifecycleExtRead(t, &s, plans.FlowRequest, base, prefix+pair+"\r\n", len(prefix))
	done, coverage := s.Context(), s.Coverage()
	first := lifecycleExtAt(t, req, base+len(head+"Accept: "), len(media), plans.FlowHeaderValue, plans.HeaderValue)
	saved, ok := first.Vector()
	if !ok || coverage.Unavailable == 0 || !coverage.Incomplete() {
		t.Fatal("transport completion lost the distinction between metadata and projected values")
	}

	// Reuse the session in the opposite direction before inspecting the request.
	const reply = "HTTP/1.1 204 OK\r\nSet-Cookie: n="
	resp, _ := lifecycleExtRead(t, &s, plans.FlowResponse, 9, reply+"47\r\n\r\n", len(reply)+1)
	set := lifecycleExtAt(t, resp, 9+len(reply), 2, plans.FlowSetCookieValue, plans.CookieValue)
	if set.HasItem || set.Identity.Property.Role != plans.HeaderSetCookie || s.Context().Cookies != (sv.CookieContext{}) {
		t.Fatal("request list metadata crossed the direction change")
	}
	if mid.Cookies.Names != 1 || mid.Cookies.Duplicates != 0 || done.Cookies.Names != 2 ||
		done.Cookies.Duplicates != 1 || done.Cookies.DuplicateUnknown != 0 {
		t.Fatal("the two retained contexts did not describe their own committed prefixes")
	}
	for i, at := range []int{base + len(head), base + len(prefix)} {
		name := lifecycleExtAt(t, req, at, len("Accept"), plans.FlowHeaderName, plans.HeaderName)
		val := lifecycleExtAt(t, req, at+len("Accept: "), len(media), plans.FlowHeaderValue, plans.HeaderValue)
		if v, ready := val.Vector(); !ready || v != saved || val.Identity.Parent != name.Identity.Ordinal ||
			val.Identity.Property.Role != plans.HeaderAccept || val.HasItem {
			t.Fatalf("header occurrence %d lost its own binding or projection", i)
		}
		key := at + len("Accept: "+media+"\r\nCookie: ")
		k := lifecycleExtAt(t, req, key, 1, plans.FlowCookieName, plans.CookieName)
		v := lifecycleExtAt(t, req, key+2, 2, plans.FlowCookieValue, plans.CookieValue)
		if vector, ready := v.Vector(); !ready || vector[sv.DimNumericPurity] != 1 || v.View != ragel.RawView {
			t.Fatalf("cookie occurrence %d lost its numeric projection on reuse", i)
		}
		if !v.HasItem || v.Identity.Parent != k.Identity.Ordinal || v.Identity.Property.Role != plans.HeaderCookie ||
			v.Item.Start != key || v.Item.Equal != key+1 || v.Item.End != key+4 || !v.Item.First ||
			v.Item.DuplicateUnknown || v.Item.Duplicate != (i == 1) {
			t.Fatalf("cookie occurrence %d mixed per-line and per-message state", i)
		}
	}
	other := lifecycleExtAt(t, req, base+len(head+pair+"Other: "), len(media), plans.FlowHeaderValue, plans.HeaderValue)
	if _, ready := other.Vector(); ready || other.Identity.Property.Role == plans.HeaderAccept || other.HasItem {
		t.Fatal("identical spelling alone inherited a neighboring header's subscription")
	}
}

func TestFieldLifecycleExtChildOwnership(t *testing.T) {
	const base = 113
	var s sv.FieldSession
	post := func(media, body string, cut int) ([]sv.FieldResult, int) {
		t.Helper()
		h := fmt.Sprintf("POST / HTTP/1.1\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n", media, len(body))
		rows, _ := lifecycleExtRead(t, &s, plans.FlowRequest, base, h+body, len(h)+cut)
		return rows, base + len(h)
	}
	// Byte positions below are relative to the two authored bodies. Neither
	// matching text nor a parent's projection determines child ownership.
	const doc = "[{\"47\":\"47\",\"47\":47},{\"47\":\"47\"}]"
	json, j := post("application/json", doc, 18)
	const part = "--iris\r\nX-Note: 47\r\n\r\n47\r\n"
	mime, m := post("multipart/form-data; boundary=iris", part+part+"--iris--\r\n", 23)

	t.Run("object", func(t *testing.T) {
		var first ragel.Scope
		for i, pos := range [][2]int{{3, 8}, {13, 17}, {23, 28}} {
			k := lifecycleExtAt(t, json, j+pos[0], 2, plans.FlowJSONName, plans.JSONName)
			p, role := plans.FlowJSONString, plans.JSONString
			if i == 1 {
				p, role = plans.FlowJSONLiteral, plans.JSONLiteral
			}
			v := lifecycleExtAt(t, json, j+pos[1], 2, p, role)
			scope := k.Identity.Scope
			if i == 0 {
				first = scope
			}
			if scope.Tag != plans.JSONObjectScope || scope.ID == 0 || scope.Depth != 2 || scope.Parent == 0 ||
				scope.Parent != first.Parent || (scope.ID == first.ID) != (i < 2) || v.Identity.Scope != scope ||
				k.HasItem || v.HasItem {
				t.Fatalf("member %d lost object or array ownership", i)
			}
		}
	})
	t.Run("part", func(t *testing.T) {
		var first ragel.Scope
		for i, at := range []int{m, m + len(part)} {
			k := lifecycleExtAt(t, mime, at+8, len("X-Note"), plans.FlowPartName, plans.PartName)
			h := lifecycleExtAt(t, mime, at+16, 2, plans.FlowPartHeader, plans.PartHeader)
			d := lifecycleExtAt(t, mime, at+22, 2, plans.FlowPartData, plans.PartData)
			scope := k.Identity.Scope
			if i == 0 {
				first = scope
			}
			if scope.Tag != plans.MultipartScope || scope.ID == 0 || scope.Parent != first.Parent ||
				(i == 1 && scope.ID == first.ID) || h.Identity.Scope != scope || d.Identity.Scope != scope ||
				h.Identity.Parent != k.Identity.Ordinal || h.HasItem || d.HasItem {
				t.Fatalf("part %d lost header pairing or sibling isolation", i)
			}
		}
	})
}

func TestFieldLifecycleExtSelectionReuse(t *testing.T) {
	d, err := sv.DefaultHTTPDetector()
	if err != nil {
		t.Fatalf("detector setup failed: %T", err)
	}
	cfg, err := sv.DefaultHTTPMultiConfig()
	if err != nil {
		t.Fatalf("configuration failed: %T", err)
	}
	cfg.Selection = ragel.RegionSelection{} // retain every candidate
	var w sv.HTTPRegionWorkspace
	defer w.Close()
	var sources sv.HTTPSourceMap
	scan := func(raw []byte, c sv.HTTPMultiConfig) sv.HTTPDetection {
		t.Helper()
		r, _, err := d.DetectSourceTraceInto(raw, c, nil, &w, nil, &sources)
		if err != nil {
			t.Fatalf("scan failed: %T", err)
		}
		return r
	}

	const left = "GET /?left="
	const value = "orchard"
	const right = left + value + "&right="
	raw := []byte(right + value + " HTTP/1.1\r\n\r\n")
	r := scan(raw, cfg)
	buf := make([]sv.HTTPSelectedField, 16)
	full, old := r.SelectionInto(buf[:0], &sources)
	if len(old) < 2 || &old[0] != &buf[0] || full.Incomplete || full.SelectionCapped || full.Deselected != 0 {
		t.Fatalf("uncapped selection returned %d fields, issues %d", len(old), full.Issues)
	}
	saved := slices.Clone(old)
	clear(raw)

	// A nil mapping must clear every source slot, including in reused storage.
	dst := slices.Clone(old)
	_, plain := r.SelectionInto(dst, nil)
	if len(plain) != len(old) || &plain[0] != &dst[0] {
		t.Fatal("unmapped selection did not reuse its destination")
	}
	for i := range plain {
		if plain[i].Source != (sv.HTTPFieldOffsets{}) {
			t.Fatalf("unmapped rank %d retained metadata", i+1)
		}
	}

	const next = "GET /cart?size=2048&colour=blue&caption=green&format=book HTTP/1.1\r\n\r\n"
	const limits = sv.HTTPFieldLimit | sv.HTTPSelectionLimit
	capped := cfg
	capped.Selection = ragel.RegionSelection{MaxK: 1}
	r = scan([]byte(next), capped)
	top, dst := r.SelectionInto(dst, &sources)
	if !top.Incomplete || !top.SelectionCapped || top.Deselected == 0 || top.Issues&limits != sv.HTTPSelectionLimit || len(dst) != 1 {
		t.Errorf("top-K limit: selected %d, deselected %d, issues %d", len(dst), top.Deselected, top.Issues)
	}
	limited := cfg
	limited.Limits.MaxRegions = 1
	r = scan([]byte(next), limited)
	bounded, dst := r.SelectionInto(dst, &sources)
	if !bounded.Incomplete || bounded.SelectionCapped || bounded.Issues&limits != sv.HTTPFieldLimit {
		t.Errorf("field limit conflated with selection limit: issues %d", bounded.Issues)
	}
	r = scan([]byte("GET / HTTP/1.1\r\n\r\n"), cfg)
	empty, dst := r.SelectionInto(dst, &sources)
	if empty.Incomplete || empty.SelectionCapped || empty.Issues != 0 || empty.Deselected != 0 || len(dst) != 0 {
		t.Errorf("empty message retained budget or rank state: issues %d, selected %d", empty.Issues, len(dst))
	}

	// Check the caller's original rows after both shared objects were reused.
	// Index is a physical occurrence. Position is a rank, not a wire offset.
	if !slices.Equal(old, saved) {
		t.Fatal("previous selection changed on workspace or source-map reuse")
	}
	indices := [2]int{-1, -1}
	for i, f := range old {
		if f.Position != i+1 {
			t.Fatalf("non-contiguous rank at slot %d", i)
		}
		if f.Location != sv.LocQuery || f.Identifier {
			continue
		}
		for slot, at := range []int{len(left), len(right)} {
			if f.Source.Wire == (sv.HTTPFieldSpan{Start: at, End: at + len(value)}) {
				if indices[slot] != -1 || f.Source.Entity != (sv.HTTPFieldSpan{}) {
					t.Fatalf("query occurrence %d duplicated or mapped into the body", slot)
				}
				indices[slot] = f.Index
			}
		}
	}
	if indices[0] < 0 || indices[1] <= indices[0] {
		t.Fatalf("equal query values lost distinct source identities: %v", indices)
	}
}

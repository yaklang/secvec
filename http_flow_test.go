package secvec

import (
	"bytes"
	"fmt"
	"reflect"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestHTTPFlowScratchReleasesNamesAndJSON(t *testing.T) {
	const req = "POST /Items HTTP/1.1\r\nHost: local\r\nCookie: theme=blue; id=42\r\nCookie: theme=green\r\nContent-Type: application/json\r\nContent-Length: 14\r\n\r\n{\"item\":\"tea\"}"
	var sc httpFlowScratch
	for _, screen := range []bool{false, true} {
		if screen {
			sc.batch.regions = &httpRegionBudget{screen: true, maxFields: 64, maxBytes: 8192, decodeBytes: 8192}
			sc.batch.views = &httpParamViews{}
		}
		var fd FlowDissection
		dissectHTTP([]byte(req), nil, FlowMeta{}, req, &fd, &sc, nil, true)
		// The delivery closure borrows both the request and its base string.
		// Neither it nor any input-backed field may outlive the message.
		consumer := &sc.session.session.consumer
		if consumer.observePtr != nil || consumer.observe != nil {
			t.Error("request names retained by field callback", screen)
		}
		for _, p := range sc.batch.rawSlices[:cap(sc.batch.rawSlices)] {
			if p != nil {
				t.Error("request body retained", screen)
			}
		}
		if c := sc.session.Coverage(); !c.Done || c.WireBytes != len(req) {
			t.Errorf("incomplete request delivery: %+v", c)
		}
	}
}

func TestHTTPAddBytesArgumentGuards(t *testing.T) {
	var views httpParamViews
	b := httpParamBatch{views: &views}
	for _, tc := range []struct {
		loc       ParamLocation
		container uint8
		value     string
		want      ragel.SyntaxLanguage
		selected  bool
	}{
		{LocHeader, httpOpaque, "1 abcdefghijklmnopqrstuvwxyz1234", ragel.SyntaxSQL, true},
		{LocHeader, httpOpaque, "1 abcdefghijklmnopqrstuvwxyz123", 0, false},
		{LocPath, httpOpaque, "2 abcdefghijklmnopqrstuvwxyz1234", ragel.SyntaxSQL, true},
		{LocPath, httpOpaque, "a abcdefghijklmnopqrstuvwxyz1234", 0, false},
		{LocBody, httpOpaque, "query items { name }", 0, true},
		{LocBody, httpJSON, "[1,2,3]", 0, false},
		{LocBody, httpForm, "query+items", 0, true},
		{LocQuery, httpOpaque, "query items { name }", 0, true},
	} {
		b.regions = &httpRegionBudget{screen: true, business: &httpVariableIndex{}}
		b.current = httpFieldMeta{component: httpValueOnly, container: tc.container, argument: 1, formPlus: tc.container == httpForm}
		raw := []byte(tc.value)
		want, selected := tc.want, tc.selected
		views.fields = views.fields[:0]
		b.addBytes(tc.loc, "item", tc.value, raw)
		if len(views.fields) != 1 || views.fields[0].argument != want || b.regions.arguments != selected || b.current.argument != 1 {
			t.Fatalf("%s %q expected argument %d, selected %t", tc.loc, tc.value, want, selected)
		}
	}
}

func TestHTTPFlowWarmFieldCopies(t *testing.T) {
	const req = "POST /items HTTP/1.1\r\nHost: local\r\nReferer: https://example.org/search?q=tea\r\nOrigin: https://example.org\r\nCookie: a=01234567; b=blue\r\nContent-Type: application/json\r\nContent-Length: 14\r\n\r\n{\"item\":\"tea\"}"
	raw := []byte(req)
	var sc httpFlowScratch
	var views httpParamViews
	var budget httpRegionBudget
	b := &sc.batch
	b.views, b.regions = &views, &budget
	run := func() {
		b.slots, b.rawSlices = b.slots[:0], b.rawSlices[:0]
		views.fields, views.references = views.fields[:0], views.references[:0]
		budget = httpRegionBudget{screen: true, maxFields: 64, maxBytes: 8192, decodeBytes: 8192}
		var fd FlowDissection
		dissectHTTP(raw, nil, FlowMeta{}, req, &fd, &sc, nil, true)
	}
	run()
	if len(views.references) != 2 || len(views.fields) != len(b.slots) {
		t.Fatal("missing field or reference", len(views.references), len(views.fields), len(b.slots))
	}
	if n := testing.AllocsPerRun(100, run); n != 0 {
		t.Fatalf("warm dissection allocated %g times", n)
	}
}

func TestHTTPProtocolCache(t *testing.T) {
	// Independent closed-field reference versus the joint region plan. A
	// new occurrence must not see either another lane or a stale suffix.
	reader := argumentContractProtocol(t)
	var path httpPathProjection
	check := func(ua, body, origin []byte, screen bool) {
		t.Helper()
		lanes := [4][]byte{nil, ua, body, origin}
		got, work := reader.batch(t, lanes)
		var want [4]*httpProtocolFlags
		var stats HTTPScanStats
		if path.facts.Bytes > 0 {
			got[0] = new(httpProtocolFlags)
			path.protocol(got[0], &reader.declarations.pathFlags)
			want[0] = new(httpProtocolFlags)
		}
		for i, raw := range lanes {
			if len(raw) == 0 {
				continue
			}
			if i == 2 {
				raw = raw[:min(2048, len(raw))]
			}
			stats.ProtocolCalls = 1
			stats.ProtocolRegions++
			stats.ProtocolBytes += len(raw)
			ref := reader.single(t, raw)
			if screen && i == 2 && len(raw) < 7 {
				ref = httpProtocolFlags{}
			}
			want[i] = &ref
		}
		if work.Batches != stats.ProtocolCalls || work.Scanned != stats.ProtocolRegions || work.Bytes != stats.ProtocolBytes || !reflect.DeepEqual(got, want) {
			t.Errorf("projection mismatch for lengths %d/%d/%d, screen=%t: got %+v, want %+v", len(ua), len(body), len(origin), screen, work, stats)
		}
	}
	check(nil, nil, nil, true)
	for n := 1; n < 7; n++ {
		body := []byte("abcdef")[:n]
		check(nil, body, nil, true)
		var sc httpFlowScratch
		sc.batch.regions = &httpRegionBudget{screen: true, maxFields: 64, maxBytes: 8192}
		req := fmt.Sprintf("POST / HTTP/1.1\r\nContent-Length: %d\r\n\r\n%s", n, body)
		var fd FlowDissection
		dissectHTTP([]byte(req), nil, FlowMeta{}, req, &fd, &sc, nil, true)
		if sc.batch.stats.ProtocolCalls != 0 || sc.batch.stats.ProtocolBytes != 0 {
			t.Error("short screening body reached scanner")
		}
	}
	check(nil, []byte("abc"), nil, false)
	check(nil, []byte("\"query\""), nil, true)
	ua, body, origin := []byte("Mozilla/5.0 Chrome/131.0"), []byte("{\"jsonrpc\":\"2.0\"}"), []byte("oast.example")
	check(ua, body, origin, true)
	check(ua, body, origin, false)
	check(ua, body, origin, true)
	path.facts.Bytes = 5
	check(ua, []byte("sample2"), origin, true)
	check(ua, body, origin, true)
	check(ua, []byte("short"), origin, true)
	check(ua, body, origin, true)
	clear(ua)
	clear(origin)
	clear(body)
	for _, n := range []int{0, 1} {
		ua, body, origin = bytes.Repeat([]byte("u"), 256+n), bytes.Repeat([]byte("b"), 128+n), bytes.Repeat([]byte("o"), 128+n)
		check(ua, body, origin, false)
		check(ua, body, origin, true)
	}
	check(nil, bytes.Repeat([]byte("b"), 2049), nil, true)
}

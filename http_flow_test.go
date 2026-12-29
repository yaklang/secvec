package secvec

import (
	"bytes"
	"reflect"
	"testing"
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
		if !reflect.ValueOf(sc.cookieNames).IsZero() || !reflect.ValueOf(sc.seenHdrNames).IsZero() {
			t.Fatal("request names retained", screen)
		}
		if sc.batch.jsonCursor.Slice(0, 0) != nil {
			t.Fatal("request body retained", screen)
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
	}{
		{LocHeader, httpOpaque, "1 abcdefghijklmnopqrstuvwxyz1234"},
		{LocHeader, httpOpaque, "1 abcdefghijklmnopqrstuvwxyz123"},
		{LocPath, httpOpaque, "2 abcdefghijklmnopqrstuvwxyz1234"},
		{LocPath, httpOpaque, "a abcdefghijklmnopqrstuvwxyz1234"},
		{LocBody, httpOpaque, "query items { name }"},
		{LocBody, httpJSON, "[1,2,3]"},
		{LocBody, httpForm, "query+items"},
		{LocQuery, httpOpaque, "query items { name }"},
	} {
		b.regions = &httpRegionBudget{screen: true, business: &httpVariableIndex{}}
		b.current = httpFieldMeta{component: httpValueOnly, container: tc.container, argument: 1, formPlus: tc.container == httpForm}
		raw := []byte(tc.value)
		want := argumentCandidate(tc.loc, &b.current, raw)
		selected := want != 0 || (tc.loc == LocBody || tc.loc == LocQuery) && selectionPrefix(tc.value, &b.current)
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
		b.slots, b.identifiers = b.slots[:0], b.identifiers[:0]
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
	var sc httpFlowScratch
	var direct requestScan
	defer func() {
		for _, s := range []*requestScan{&sc.request, &direct} {
			if s.scratch != nil {
				s.scratch.Close()
			}
		}
	}()
	var path httpPathProjection
	var got, want HTTPScanStats
	check := func(ua, body, origin []byte, screen bool) {
		t.Helper()
		a, b, c, d := sc.projectRequest(&path, ua, body, origin, screen, &got)
		w, x, y, z := direct.projected(&path, ua, body, origin, &want)
		if screen && len(body) > 0 && len(body) < 7 {
			// Other lanes' patterns may match, but no body markers can.
			y = &httpProtocolFlags{}
		}
		if got != want || !reflect.DeepEqual([4]*httpProtocolFlags{a, b, c, d}, [4]*httpProtocolFlags{w, x, y, z}) {
			t.Fatalf("projection mismatch for lengths %d/%d/%d, screen=%t: got %+v, want %+v", len(ua), len(body), len(origin), screen, got, want)
		}
	}
	check(nil, nil, nil, true)
	for n := 1; n < 7; n++ {
		check(nil, []byte("abcdef")[:n], nil, true)
	}
	if sc.request.scratch != nil {
		t.Fatal("short screening body reached scanner")
	}
	check(nil, []byte("abc"), nil, false)
	check(nil, []byte(`"query"`), nil, true)
	ua, body, origin := []byte("Mozilla/5.0 Chrome/131.0"), []byte(`{"jsonrpc":"2.0"}`), []byte("oast.example")
	check(ua, body, origin, true)
	ue := &sc.uaCache[int(protocolFlagHash(ua))&(len(sc.uaCache)-1)]
	be := &sc.bodyCache[int(protocolFlagHash(body))&(len(sc.bodyCache)-1)]
	oe := &sc.originCache[int(protocolFlagHash(origin))&(len(sc.originCache)-1)]
	_, u, b, o := sc.projectRequest(&path, ua, body, origin, false, &HTTPScanStats{})
	if u != &ue.flags || b != &be.flags || o != &oe.flags {
		t.Fatal("repeated input missed cache")
	}
	check(ua, body, origin, true)
	path.facts.Bytes = 5
	check(ua, []byte("sample2"), origin, true)
	check(ua, body, origin, true)
	check(ua, []byte("short"), origin, true)
	// Keep the hash and length but poison the key and flags. Only the
	// exact byte comparison can reject this entry.
	ue.buf[0] ^= 1
	ue.flags[0] ^= 1
	check(ua, body, origin, true)
	clear(ua)
	clear(body)
	clear(origin)
	if string(ue.buf[:ue.n]) != "Mozilla/5.0 Chrome/131.0" || string(be.buf[:be.n]) != `{"jsonrpc":"2.0"}` || string(oe.buf[:oe.n]) != "oast.example" {
		t.Fatal("cache borrowed a request buffer")
	}
	for _, n := range []int{0, 1} {
		ua, body, origin = bytes.Repeat([]byte("u"), 256+n), bytes.Repeat([]byte("b"), 128+n), bytes.Repeat([]byte("o"), 128+n)
		check(ua, body, origin, false)
		check(ua, body, origin, true)
		_, u, b, o = sc.projectRequest(&path, ua, body, origin, true, &HTTPScanStats{})
		if (u == (*httpProtocolFlags)(&sc.request.flags[1])) != (n == 1) ||
			(b == (*httpProtocolFlags)(&sc.request.flags[2])) != (n == 1) ||
			(o == (*httpProtocolFlags)(&sc.request.flags[3])) != (n == 1) {
			t.Fatalf("cache cutoff mismatch at offset %d", n)
		}
	}
	check(nil, bytes.Repeat([]byte("b"), 2049), nil, true)
	if n := testing.AllocsPerRun(100, func() {
		// Alternate misses and hits while reusing the same backing array.
		body[0] ^= 1
		for range 2 {
			sc.projectRequest(&path, ua[:256], body[:128], origin[:128], true, &got)
		}
	}); n != 0 {
		t.Fatalf("protocol cache allocated %g times", n)
	}
}

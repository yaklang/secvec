package secvec_tests

import (
	"slices"
	"strings"
	"testing"

	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/vecplan"
)

func TestHTTPPathAndSampleBoundaries(t *testing.T) {
	ws := new(secvec.FlowWorkspace)
	for _, tc := range []struct {
		path string
		want bool
	}{
		{"/.WELL-KNOWN/info", false}, {"/.well-known", false}, {"/.well-known/.hidden", true},
		{"/.well-known2", true}, {"/report.sql.zip", true}, {"/report.sql.back", false}, {"/orders~", true},
		{"/" + strings.Repeat("s", 251) + ".envx", true}, {"/" + strings.Repeat("s", 252) + ".env", false},
		{"/api/1/web.config", true}, {"/api/1/2", false},
	} {
		fd, v := secvec.DissectHTTPParamsInto([]byte("GET "+tc.path+"?id=1 HTTP/1.1\n\n"), nil, ws)
		idx := slices.IndexFunc(fd.Params, func(p secvec.ParamSlot) bool { return p.Name == "_uri_path" })
		if (idx >= 0) != tc.want || tc.want && (idx != len(fd.Params)-2 || v[idx][secvec.DimHTTPParamPath] != 1) {
			t.Errorf("path %q: slot %d", tc.path, idx)
		}
	}
	for _, n := range []int{251, 252} {
		fd := secvec.DissectHTTPInto(nil, []byte("HTTP/1.1 200 OK\n\n   "+strings.Repeat("a", n)+"<body>"), ws)
		if (fd.Vec2x[secvec.Dim2xHTTPRespIsHTML] > 0) != (n == 251) {
			t.Errorf("sample boundary %d", n)
		}
	}
}

func TestHTTPPairBoundaries(t *testing.T) {
	req := []byte("POST /?a+b=one+two&free+text&key=a=b&&empty= HTTP/1.1\nCookie: a+b=one+two; key=a=b; skip; z=3 \nContent-Type: application/x-www-form-urlencoded\n\nkey=one+two&x=2")
	fd := secvec.DissectHTTPInto(req, nil, nil)
	want := []string{"a b=one two", "free text", "a=b", "", "one+two", "a=b", "3", "one two", "2"}
	if len(fd.Params) != len(want) {
		t.Fatalf("fields: %d", len(fd.Params))
	}
	for i, s := range want {
		v := secvec.EmbedPayload2x([]byte(s))
		if !slices.Equal(v[:88], fd.Params[i].Vec2x[:88]) {
			t.Errorf("field %d %s input changed", i, fd.Params[i].Name)
		}
	}
	if fd.Params[0].Value != "one+two" || fd.Params[4].Name != "a+b" || fd.Params[1].Name != "_raw" {
		t.Fatal("lost wire spelling")
	}
}

func TestHTTPParamIntegrityAndReuse(t *testing.T) {
	ws := new(secvec.FlowWorkspace)
	for _, body := range []string{"{\"name\":\"broken", "{\"name\":\"ok\"]", strings.Repeat("[", 34) + "\"deep\"" + strings.Repeat("]", 34)} {
		_, v := secvec.DissectHTTPParamsInto([]byte("POST / HTTP/1.1\nContent-Type: application/json\n\n"+body), nil, ws)
		if len(v) != 1 || v[0][secvec.DimHTTPParamComplete] != 0 || v[0][secvec.DimHTTPParamIncomplete] != 1 || !ws.ScanStats().Incomplete {
			t.Fatalf("expected incomplete JSON for %q", body)
		}
	}
	_, v := secvec.DissectHTTPParamsInto([]byte("POST / HTTP/1.1\nContent-Type: application/x-www-form-urlencoded\n\n{\"id\":42}"), nil, ws)
	if len(v) != 1 || v[0][secvec.DimHTTPParamContainerConflict] != 1 {
		t.Fatal("missed declared form/JSON mismatch")
	}
	_, v = secvec.DissectHTTPParamsInto([]byte("GET /?id=1&other=%zz HTTP/1.1\n\n"), nil, ws)
	if v[0][secvec.DimHTTPParamIncomplete] != 0 || v[0][secvec.DimHTTPParamComplete] != 1 || v[1][secvec.DimHTTPParamEncodingFit] != 0 {
		t.Fatalf("encoding or stale state: %v", v[1][96:104])
	}
	_, v = secvec.DissectHTTPParamsInto(nil, nil, ws)
	if len(v) != 0 {
		t.Fatal("retained previous request")
	}
}

func TestHTTPOverflowIsIsolatedAndBounded(t *testing.T) {
	ws := new(secvec.FlowWorkspace)
	req := []byte("GET /?" + strings.Repeat("normal=42&", 48) + "first=alpha&second=beta&third=7 HTTP/1.1\r\n\r\n")
	fd, v := secvec.DissectHTTPParamsInto(req, nil, ws)
	if len(v) != 51 || ws.ScanStats().OverflowFields != 3 {
		t.Fatal("expected three separate overflow fields")
	}
	for i := 48; i < 51; i++ {
		p := &fd.Params[i]
		want := secvec.EmbedPayload2x([]byte(p.Value))
		if p.Name == "_overflow" || !slices.Equal(v[i][:88], want[:88]) || v[i][secvec.DimHTTPParamIncomplete] != 1 {
			t.Fatal("cross-field evidence")
		}
	}
	req = []byte("GET /?" + strings.Repeat("id=1&", 400) + "late=..%2Fnotes HTTP/1.1\r\n" + strings.Repeat("Cookie: mode=basic\r\n", 120) + "\r\n")
	fd, v = secvec.DissectHTTPParamsInto(req, nil, ws)
	st := ws.ScanStats()
	if st.InputFields > 48+24+expectedOverflowFields || st.OmittedFields == 0 || st.SummarizedFields == 0 || len(fd.Params) > 48+24+expectedOverflowKeep || st.FilteredCookies != 96 {
		t.Fatalf("unbounded field count: %+v", st)
	}
	idx := slices.IndexFunc(fd.Params, func(p secvec.ParamSlot) bool { return p.Name == "late" })
	if idx < 0 || v[idx][secvec.DimHTTPParamDecodeDepth] == 0 {
		t.Fatal("later structured field lost")
	}
	for _, p := range fd.Params {
		if p.Name == "_overflow" {
			t.Fatal("synthetic field")
		}
	}
	_, v = secvec.DissectHTTPParamsInto([]byte("GET /?id=42 HTTP/1.1\n\n"), nil, ws)
	if len(v) != 1 || v[0][secvec.DimHTTPParamIncomplete] != 0 || ws.ScanStats().OverflowFields != 0 {
		t.Fatal("stale budget")
	}
}

func TestHTTPOriginAndFieldScope(t *testing.T) {
	ws := new(secvec.FlowWorkspace)
	for _, tc := range []struct {
		headers string
		calls   int
		names   []string
	}{
		{"Origin: https://shop.example\r\nX-Req: one\r\n", 1, []string{"x-req"}},
		{"Origin: https://oast.example\r\nX-Req: one\r\n", 1, []string{"origin", "x-req"}},
		{"Origin: https://oast.example\r\nX-Req: one\r\nOrigin: https://shop.example\r\n", 2, []string{"origin", "x-req"}},
	} {
		fd, v := secvec.DissectHTTPParamsInto([]byte("GET /api HTTP/1.1\r\n"+tc.headers+"\r\n"), nil, ws)
		if len(v) != len(tc.names) || ws.ScanStats().ProtocolCalls != tc.calls {
			t.Fatalf("origin handling: %d slots, %+v", len(v), ws.ScanStats())
		}
		for i, name := range tc.names {
			if fd.Params[i].Name != name || v[i][secvec.DimHTTPParamHeader] != 1 {
				t.Fatalf("header %d: expected %s", i, name)
			}
		}
	}
	req := []byte("GET /?id=1 HTTP/1.1\r\nCookie: " + strings.Repeat("pref=ok; ", 35) + "\r\n\r\n")
	_, v := secvec.DissectHTTPParamsInto(req, nil, ws)
	if v[0][secvec.DimHTTPParamIncomplete] != 0 || v[1][secvec.DimHTTPParamIncomplete] != 1 {
		t.Fatal("cookie budget leaked into query context")
	}
}

func TestHTTPParamJSONScopesAndArrays(t *testing.T) {
	w := new(secvec.FlowWorkspace)
	req := []byte("POST / HTTP/1.1\nContent-Type: application/json\n\n" + `{"qty":[1,2,3],"items":[{"id":11},{"id":12}],"meta":{"id":1,"id":"two"}}`)
	fd, v := secvec.DissectHTTPParamsInto(req, nil, w)
	if len(v) != 7 {
		t.Fatalf("array leaves: got %d", len(v))
	}
	for i, name := range []string{"qty", "qty", "qty", "id", "id", "id", "id"} {
		if fd.Params[i].Name != name || (v[i][secvec.DimHTTPParamRepeated] != 0) != (i >= 5) {
			t.Errorf("wrong JSON group #%d", i)
		}
	}
	for _, padding := range []int{0, 2100} {
		ld := `{"@type":"Product","name":"` + strings.Repeat("a", padding) + `","@context":"https://schema.org"}`
		fd, _ = secvec.DissectHTTPParamsInto([]byte("POST / HTTP/1.1\nContent-Type: application/json\n\n"+ld), nil, w)
		if len(fd.Params) != 3 || fd.Params[0].Value != "Product" {
			t.Fatal("JSON-LD context lost")
		}
	}
}

func TestHTTPParamBoundedLocations(t *testing.T) {
	w := new(secvec.FlowWorkspace)
	req := "POST " + strings.Repeat("/12", 150) + "?" + strings.Repeat("k=1&", 48) + "large=" + strings.Repeat("a", expectedOverflowBytes+1) + " HTTP/1.1\r\n" +
		strings.Repeat("X-Seq: 2\r\n", 161) + "Content-Type: application/json\r\n\r\n[" + strings.Repeat("5,", 179) + "6]"
	fd, v := secvec.DissectHTTPParamsInto([]byte(req), nil, w)
	st := w.ScanStats()
	if st.InputFields != len(v)+st.SummarizedFields || st.OverflowFields != 102+1+113+156 || st.OmittedFields == 0 {
		t.Fatalf("incorrect budgets: %+v", st)
	}
	var counts [5]int
	for i, p := range fd.Params {
		counts[expectedLocationIndex(p.Location)]++
		if p.Name == "_overflow" || p.Name == "large" || !slices.Equal(v[i][:88], p.Vec2x[:88]) {
			t.Fatalf("invalid field %d", i)
		}
	}
	if counts != [5]int{51, 48, 27, 51, 0} {
		t.Fatalf("unbounded output %v", counts)
	}
}

func TestHTTPParamRequestOnlyPeers(t *testing.T) {
	a := secvec.EmbedHTTPParams2x([]byte("GET /?id=12&path=..%2Fdocs HTTP/1.1\n\n"))
	b := secvec.EmbedHTTPParams2x([]byte("GET /?id=34&path=..%2Fdocs HTTP/1.1\n\n"))
	if len(a) != 2 || len(b) != 2 || a[1][secvec.DimHTTPParamRisk] <= 0 || a[0][secvec.DimHTTPParamPeerRisk] != a[1][secvec.DimHTTPParamRisk] || a[1][secvec.DimHTTPParamPeerRisk] != 0 {
		t.Fatal("peer evidence includes self")
	}
	if !slices.Equal(a[0][secvec.DimHTTPParamSketchStart:], b[0][secvec.DimHTTPParamSketchStart:]) {
		t.Fatal("parameter value hashed into structural sketch")
	}
}

func TestHTTPParamProtocolAnomaly(t *testing.T) {
	req := []byte("POST /orders?id=1 HTTP/1.1\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\nx=7")
	ws := new(secvec.FlowWorkspace)
	_, fields := secvec.DissectHTTPParamsInto(req, nil, ws)
	if len(fields) != 2 || fields[0][secvec.DimHTTPParamProtocolAnomaly] != 1 || fields[1][secvec.DimHTTPParamProtocolAnomaly] != 1 {
		t.Fatal("missing duplicate length evidence")
	}
	secvec.DissectHTTPInto([]byte("GET / HTTP/1.1\r\nHost: example.org\r\n\r\n"), nil, ws)
	_, fields = secvec.DissectHTTPParamsInto([]byte("GET /?id=1 HTTP/1.1\r\n\r\n"), nil, ws)
	if len(fields) != 1 || fields[0][secvec.DimHTTPParamProtocolAnomaly] != 0 {
		t.Fatal("stale protocol evidence")
	}
}

func TestHTTPProtocolLanes(t *testing.T) {
	for _, program := range secvec.InspectHTTPCompilation() {
		if program.AlwaysOn != 0 || len(program.Modules) == 0 {
			t.Fatal("missing or ungated HTTP program", program)
		}
	}
	ws := new(secvec.FlowWorkspace)
	const path = "/api/v1/orders"
	const ua = "Mozilla/5.0 Chrome/131.0"
	const body = "{\"note\":\"/login\",\"id\":4}"
	const resp = "{\"items\":[1,2]}"
	for _, n := range []int{1, 16, 48} {
		req := []byte("POST " + path + "?" + strings.Repeat("q=12&", n) + " HTTP/1.1\r\nUser-Agent: " + ua + "\r\nCookie: path=/login; user=abc\r\nContent-Type: application/json\r\n\r\n" + body)
		reply := []byte("HTTP/1.1 200 OK\r\n\r\n" + resp)
		fd := secvec.DissectHTTPInto(req, reply, ws)
		st := ws.ScanStats()
		if st.InputBytes != len(req)+len(reply) || st.ProtocolCalls != 2 || st.ProtocolRegions != 4 ||
			st.ProtocolBytes != len(path)+len(ua)+len(body)+len(resp) || st.InputFields != len(fd.Params) ||
			st.PayloadBatches != 0 || st.BatchedFields != 0 || st.ScalarFields != 0 ||
			st.ProjectedFields != st.InputFields || st.ProjectedBytes != st.PayloadBytes {
			t.Fatalf("%d keys: stats %+v", n, st)
		}
		if fd.Vec2x[secvec.Dim2xHTTPIsAuthLogin] != 0 || fd.Vec2x[secvec.Dim2xHTTPBrowserUA] == 0 || fd.Vec2x[secvec.Dim2xHTTPRespIsJSON] != 1 {
			t.Fatal("evidence leaked between HTTP regions")
		}
		secvec.DissectHTTPParamsInto(req, reply, ws)
		if ws.ScanStats() != st {
			t.Fatal("parameter view triggered extra scans")
		}
	}
	secvec.DissectHTTPInto(nil, nil, ws)
	if ws.ScanStats() != (secvec.HTTPScanStats{}) {
		t.Fatal("stale counters")
	}
}

func TestPairKeyTransitions(t *testing.T) {
	// Compare each prefix against the literal definition, independently
	// of the encoded state or the byte class table.
	check := func(name string) {
		t.Helper()

		// The packed shape and the projection-word id are wire contracts.
		const (
			nameUpper            = 1
			nameDot              = 1 << 8
			nameLower            = 1 << 16
			nameOther            = 1 << 24
			columnProjectionWord = 2
		)
		var shape uint32
		lower := make([]byte, 0, len(name))
		var suspicious, selectKey bool
		for i := 0; i < len(name); i++ {
			c := name[i]
			if !suspicious {
				switch c {
				case ' ', '\t', '/', '%', '=', '<', '>', '\'', '"', '`', '$', '{', '}', '(', ')', ';', '|', '\\':
					suspicious = true
				default:
					switch {
					case c >= 'a' && c <= 'z':
						shape += nameLower
					case c >= 'A' && c <= 'Z':
						shape += nameUpper
					case c == '.':
						shape += nameDot
					case c == '_' || c >= '0' && c <= '9':
						shape += nameOther
					}
					if c >= 'A' && c <= 'Z' {
						c += 'a' - 'A'
					}
					lower = append(lower, c)
					s := string(lower)
					selectKey = strings.HasSuffix(s, "select")
					suspicious = selectKey || strings.HasSuffix(s, "..") || strings.HasSuffix(s, "union")
				}
			}
			k := vecplan.FormNames().Inspect([]byte(name[:i+1]))
			if uint32(k.FirstShape) != shape || k.Contains != suspicious || vecplan.FormNames().First(k, columnProjectionWord) != selectKey {
				t.Fatalf("prefix %q, shape=%x suspicious=%v select=%v, got %+v", name[:i+1], shape, suspicious, selectKey, k)
			}
		}
	}
	for _, name := range []string{"seLEct", "UUnion", "sElSEleCt", ".abc..z", "unioNselect", "se%40lect", "xx..select", "local...test", "localSELE.CT"} {
		check(name)
	}
	for i := 0; i < 256; i++ {
		c := string([]byte{byte(i)})
		for _, before := range []string{"", ".", "Unio", "seleC", "profile"} {
			check(before + c + "select")
		}
	}
}

func TestMetadataKeyTransitions(t *testing.T) {
	for _, tc := range []struct {
		name          string
		cookie, query bool
	}{
		{"a.bc", true, true}, {"unit_selector", false, false},
		{"r.uniOn", false, false}, {"r.unio", true, true},
		{"a..b", false, false}, {"__proto__", false, false},
		{"org%40group", true, false}, {"org%40g%40h", false, false},
		{"sel%40ect", true, false}, {"org%40Select", false, false},
		{"org%40", false, false}, {"%40group", false, false},
	} {
		plan := vecplan.MetadataNames()
		accepted := func(join byte) bool {
			f, ok := plan.Identifier([]byte(tc.name), join)
			return ok && !f.Exact && !f.Contains
		}
		c, q := accepted('@'), accepted(0)
		if c != tc.cookie || q != tc.query {
			t.Errorf("key %q cookie=%t query=%t", tc.name, c, q)
		}
	}
}

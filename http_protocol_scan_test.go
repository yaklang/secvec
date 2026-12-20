package secvec

import (
	"bytes"
	"github.com/yaklang/minirehs/ragel"
	"testing"
)

// Use standalone scans as the oracle, including all flags the protocol
// program defines. A shorter batch must not expose an earlier lane.
func TestRequestProtocolFlagsAndCoverage(t *testing.T) {
	hr := getRulesEngine().http()
	p := hr.requestProg
	sc, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	var s requestScan
	defer func() {
		if s.scratch != nil {
			s.scratch.Close()
		}
	}()
	for _, parts := range [][4][]byte{
		{[]byte("/images/index.png"), []byte("Mozilla/5.0 AppleWebKit/537.36"), []byte("Content-Disposition: form-data"), []byte("test.invalid")},
		{nil, nil, nil, []byte("host.invalid")},
		{nil, []byte("Index client"), append(bytes.Repeat([]byte("a"), 2048), []byte("Content-Disposition: form-data")...), nil},
		{},
		{[]byte("/dashboard"), nil, []byte("abc"), nil},
	} {
		var stats HTTPScanStats
		a, b, c, d := s.scan(parts[0], parts[1], parts[2], parts[3], &stats)
		var want HTTPScanStats
		for i, got := range [4]*httpProtocolFlags{a, b, c, d} {
			raw := parts[i]
			if len(raw) == 0 {
				if got != nil {
					t.Fatalf("part %d retained stale flags", i)
				}
				continue
			}
			if i == 2 {
				raw = raw[:min(len(raw), 2048)]
			}
			want.ProtocolCalls = 1
			want.ProtocolRegions++
			want.ProtocolBytes += len(raw)
			if _, err := p.ScanStream(raw, 0, ragel.StreamOptions{SkipLegacyMaterialize: true}, sc); err != nil {
				t.Fatal(err)
			}
			for j := 0; j < p.NumFlags(); j++ {
				id := ragel.FlagID(j)
				if got == nil || got.HasFlag(id) != sc.HasFlag(id) {
					t.Fatalf("part %d flag %d", i, id)
				}
			}
		}
		if stats != want {
			t.Fatalf("stats %+v want %+v", stats, want)
		}
	}
	// Changing programs, including pure Go views, must drop the old scanner.
	for _, wire := range []*ragel.Program{hr.httpWireProg, hr.httpWireProg.PureGoView(), hr.httpWireProg} {
		var st HTTPScanStats
		if got := s.scanWire(wire, []byte("plain"), &st); got.HasFlag(hr.httpWireFlags.polyglotMagic) || st.ProtocolBytes != 5 || st.ProtocolCalls != 1 {
			t.Fatal(st)
		}
	}
}

// These limits are relative to the end of the match on the current lane.
// They must also hold with minirehs versions using ordinary callbacks.
func TestRequestProtocolFlagWindows(t *testing.T) {
	h := getRulesEngine().http()
	var scan requestScan
	defer func() {
		if scan.scratch != nil {
			scan.scratch.Close()
		}
	}()
	for _, q := range []struct {
		raw  string
		flag ragel.FlagID
		want bool
	}{
		{"asset.PNG", h.pathFlags.staticExt, true},
		{"asset.PNG/", h.pathFlags.staticExt, false},
		{"/.WELL-known", h.pathFlags.sensitive, false},
		{"/.well-known/tag", h.pathFlags.sensitive, false},
		{"/.well-knownx", h.pathFlags.sensitive, true},
		{"a.env", h.pathFlags.sensitive, true},
		{"a.env.more", h.pathFlags.sensitive, false},
	} {
		var st HTTPScanStats
		a, z, _, _ := scan.scan([]byte(q.raw), []byte("plain"), nil, nil, &st)
		if a.HasFlag(q.flag) != q.want || z.HasFlag(q.flag) {
			t.Errorf("wrong flags for %q", q.raw)
		}
	}
	at := func(end int, pat, tail string) []byte {
		return append(bytes.Repeat([]byte{'a'}, end-len(pat)), pat+tail...)
	}
	for _, delta := range []int{-1, 0, 1} {
		var st HTTPScanStats
		path, ua := at(256+delta, ".ENV", "x"), at(256+delta, "web.CONFIG", "y")
		body, host := at(512+delta, "Content-Disposition:", "text"), at(256+delta, "/.well-known", "x")
		a, b, c, d := scan.scan(path, ua, body, host, &st)
		id := h.pathFlags.sensitive
		if a.HasFlag(id) != (delta == 0) || b.HasFlag(id) != (delta <= 0) || c.HasFlag(h.httpWireFlags.bodyDispHdr) != (delta <= 0) || d.HasFlag(id) != (delta != 0) {
			t.Fatalf("wrong boundary at %+d: %t %t %t %t", delta, a.HasFlag(id), b.HasFlag(id), c.HasFlag(h.httpWireFlags.bodyDispHdr), d.HasFlag(id))
		}
		if st.ProtocolRegions != 4 || st.ProtocolCalls != 1 || st.ProtocolBytes != len(path)+len(ua)+len(body)+len(host) {
			t.Fatalf("incorrect protocol accounting %+v", st)
		}
		for _, v := range scan.parts {
			if v != nil {
				t.Fatal("input retained after protocol scan")
			}
		}
	}
}

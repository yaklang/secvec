package secvec

import (
	"bytes"
	"github.com/yaklang/minirehs/ragel"
	"testing"
)

// Use standalone scans as the oracle, including all flags the protocol
// program defines. A shorter batch must not expose an earlier lane.
func TestRequestProtocolFlagsAndCoverage(t *testing.T) {
	scan := argumentContractProtocol(t)
	hr := &scan.declarations
	p := hr.requestProg
	for _, parts := range [][4][]byte{
		{[]byte("/images/index.png"), []byte("Mozilla/5.0 AppleWebKit/537.36"), []byte("Content-Disposition: form-data"), []byte("test.invalid")},
		{nil, nil, nil, []byte("host.invalid")},
		{nil, []byte("Index client"), append(bytes.Repeat([]byte("a"), 2048), []byte("Content-Disposition: form-data")...), nil},
		{},
		{[]byte("/dashboard"), nil, []byte("abc"), nil},
	} {
		lanes, work := scan.batch(t, parts)
		stats := HTTPScanStats{ProtocolCalls: work.Batches, ProtocolRegions: work.Scanned, ProtocolBytes: work.Bytes}
		var want HTTPScanStats
		for i, got := range lanes {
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
			ref := scan.single(t, raw)
			for j := 0; j < p.NumFlags(); j++ {
				id := ragel.FlagID(j)
				if got == nil || got.HasFlag(id) != ref.HasFlag(id) {
					t.Errorf("part %d flag %d", i, id)
				}
			}
		}
		if stats != want {
			t.Errorf("stats %+v want %+v", stats, want)
		}
	}
	// Changing programs, including pure Go views, must drop the old scanner.
	for _, wire := range []*ragel.Program{hr.httpWireProg, hr.httpWireProg.PureGoView(), hr.httpWireProg} {
		scanner, err := wire.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		got, st := argumentProtocolBatch(t, wire, scanner, [4][]byte{[]byte("plain")})
		if err := scanner.Close(); err != nil {
			t.Fatal(err)
		}
		if got[0] == nil || got[0].HasFlag(hr.httpWireFlags.polyglotMagic) || st.Bytes != 5 || st.Batches != 1 || st.Scanned != 1 {
			t.Fatal(st)
		}
	}
}

// These limits are relative to the end of the match on the current lane.
// They must also hold with minirehs versions using ordinary callbacks.
func TestRequestProtocolFlagWindows(t *testing.T) {
	scan := argumentContractProtocol(t)
	h := &scan.declarations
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
		lanes, _ := scan.batch(t, [4][]byte{[]byte(q.raw), []byte("plain")})
		a, z := lanes[0], lanes[1]
		if a.HasFlag(q.flag) != q.want || z.HasFlag(q.flag) {
			t.Errorf("wrong flags for %q", q.raw)
		}
	}
	at := func(end int, pat, tail string) []byte {
		return append(bytes.Repeat([]byte{'a'}, end-len(pat)), pat+tail...)
	}
	for _, delta := range []int{-1, 0, 1} {
		path, ua := at(256+delta, ".ENV", "x"), at(256+delta, "web.CONFIG", "y")
		body, host := at(512+delta, "Content-Disposition:", "text"), at(256+delta, "/.well-known", "x")
		lanes, st := scan.batch(t, [4][]byte{path, ua, body, host})
		a, b, c, d := lanes[0], lanes[1], lanes[2], lanes[3]
		id := h.pathFlags.sensitive
		if a.HasFlag(id) != (delta == 0) || b.HasFlag(id) != (delta <= 0) || c.HasFlag(h.httpWireFlags.bodyDispHdr) != (delta <= 0) || d.HasFlag(id) != (delta != 0) {
			t.Fatalf("wrong boundary at %+d: %t %t %t %t", delta, a.HasFlag(id), b.HasFlag(id), c.HasFlag(h.httpWireFlags.bodyDispHdr), d.HasFlag(id))
		}
		if st.Scanned != 4 || st.Batches != 1 || st.Bytes != len(path)+len(ua)+len(body)+len(host) {
			t.Fatalf("incorrect protocol accounting %+v", st)
		}
	}
}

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

//go:build minirehs_regions

package secvec

import (
	"bytes"
	"fmt"
	"reflect"
	"testing"
)

// Exercise the protocol-column contract independently of the opt-in
// metadata header cache, which must never retain bodies or origins. A one-entry
// table makes a same-length replacement collide in the very same bucket.
// A cleared source must not alter the entry. An independently computed
// projection of the replacement must not inherit poisoned evidence.
func argumentContractReuse(t testing.TB, lane int, value []byte, eligible bool) {
	t.Helper()
	var w, direct HTTPRegionWorkspace
	defer w.Close()
	defer direct.Close()
	w.ObserveProtocolColumns(func(HTTPProtocolColumn) {})
	det, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	packet := func(value []byte) []byte {
		switch lane {
		case 0:
			return []byte(fmt.Sprintf("GET /path HTTP/1.1\r\nUser-Agent: %s\r\n\r\n", value))
		case 1:
			return []byte(fmt.Sprintf("POST /path HTTP/1.1\r\nContent-Length: %d\r\n\r\n%s", len(value), value))
		default:
			return []byte(fmt.Sprintf("GET /path HTTP/1.1\r\nOrigin: %s\r\n\r\n", value))
		}
	}
	check := func(data []byte) {
		t.Helper()
		got, err := det.DetectInto(data, cfg, nil, &w)
		if err != nil {
			t.Fatal(err)
		}
		want, err := det.DetectInto(data, cfg, nil, &direct)
		if err != nil {
			t.Fatal(err)
		}
		if got.Alert != want.Alert || got.Incomplete != want.Incomplete || got.Review != want.Review || got.Evidence != want.Evidence || !reflect.DeepEqual(got.Regions.Fields, want.Regions.Fields) {
			t.Error("reused evidence differs from uncached projection")
		}
	}
	primary := packet(value)
	check(primary)
	entry := &w.protocolMemo.entries[lane]
	snapshot := *entry
	clear(primary)
	if *entry != snapshot {
		t.Error("cache borrowed a request buffer")
	}
	_, hits, n := w.ProtocolColumnStats()
	check(packet(value))
	_, again, width := w.ProtocolColumnStats()
	if (again-hits == 1 && width-n == uint64(len(value))) != eligible || (eligible && (entry.length != len(value) || *entry != snapshot)) || (!eligible && (again != hits || width != n)) {
		t.Errorf("cache cutoff or reuse mismatch for lane %d width %d: %d hits %d bytes", lane, len(value), again-hits, width-n)
	}
	changed := bytes.Clone(value)
	changed[0] ^= 1
	entry.zeroSignal = !entry.zeroSignal
	entry.prefix[0] += 1
	check(packet(changed))
	_, after, _ := w.ProtocolColumnStats()
	if after != again || eligible && entry.key == snapshot.key {
		t.Error("same bucket and width accepted a changed key")
	}
	check(packet(value))
	if eligible && *entry != snapshot {
		t.Error("cache failed to recover the unmodified projection")
	}
}

// Keep only the checks that require the HTTP detector in the region build.
func TestArgumentContractDetectorCache(t *testing.T) {
	ua, body, origin := []byte("Mozilla/5.0 Chrome/131.0"), []byte("{\"jsonrpc\":\"2.0\"}"), []byte("oast.example")
	for i, v := range [][]byte{ua, body, origin} {
		t.Run(fmt.Sprintf("reuse-%d", i), func(t *testing.T) { argumentContractReuse(t, i, v, true) })
	}
	clear(ua)
	clear(origin)
	clear(body)
	for _, n := range []int{0, 1} {
		ua, body, origin = bytes.Repeat([]byte("u"), 256+n), bytes.Repeat([]byte("b"), 128+n), bytes.Repeat([]byte("o"), 128+n)
		for i, v := range [][]byte{ua, body, origin} {
			t.Run(fmt.Sprintf("cutoff-%d-%d", n, i), func(t *testing.T) { argumentContractReuse(t, i, v, n == 0) })
		}
	}
	var w HTTPRegionWorkspace
	defer w.Close()
	w.ObserveProtocolColumns(func(HTTPProtocolColumn) {})
	det, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	packet := []byte(fmt.Sprintf("POST /path HTTP/1.1\r\nUser-Agent: %s\r\nOrigin: %s\r\nContent-Length: 128\r\n\r\n%s", ua[:256], origin[:128], body[:128]))
	if n := testing.AllocsPerRun(100, func() {
		packet[len(packet)-128] ^= 1
		for range 2 {
			if _, err := det.DetectInto(packet, cfg, nil, &w); err != nil {
				t.Fatal(err)
			}
		}
	}); n != 0 {
		t.Errorf("protocol cache allocated %g times", n)
	}
}

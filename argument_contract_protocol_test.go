package secvec

import (
	"reflect"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// Bind the protocol declarations without constructing the payload engine.
// These are two independent consumers: a portable, closed single field and
// the multi-lane output receiver. Neither keeps the borrowed action handle.
type argumentProtocol struct {
	declarations httpRules
	scanner      *ragel.RegionScanner
	closed       *ragel.ClosedActions
}

func argumentContractProtocol(t testing.TB) *argumentProtocol {
	t.Helper()
	var reader argumentProtocol
	h := &reader.declarations
	b := ragel.NewBuilder()
	h.registerPath(b)
	h.registerSensitivePath(b)
	h.registerUA(b)
	h.registerOrigin(b)
	h.registerContent(b)
	var err error
	h.requestProg, err = b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.requestProg.Close() })
	wire := ragel.NewBuilder()
	h.registerWire(wire)
	h.httpWireProg, err = wire.Compile()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.httpWireProg.Close() })
	reader.scanner, err = h.requestProg.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reader.scanner.Close() })
	reader.closed, err = h.requestProg.NewClosedActions(ragel.StreamOptions{SkipLegacyMaterialize: true}, 1<<20, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reader.closed.Close() })
	return &reader
}

func argumentProtocolFlags(t testing.TB, n int, a ragel.ActionFacts) (flags httpProtocolFlags) {
	t.Helper()
	if !a.Available(ragel.TrackRaw) {
		t.Fatal("unobserved protocol flags")
	}
	for i := 0; i < n; i++ {
		if a.AnyFlag(ragel.FlagID(i)) {
			flags[i>>6] |= 1 << (i & 63)
		}
	}
	return flags
}

func (r *argumentProtocol) single(t testing.TB, raw []byte) (flags httpProtocolFlags) {
	t.Helper()
	contractScan(t, r.closed, raw, func(out ragel.FlowActions) {
		flags = argumentProtocolFlags(t, r.declarations.requestProg.NumFlags(), out.Results())
	})
	return
}

// Submit the supplied physical lanes unchanged. All counts, including
// submitted bytes and batch count, come from the actual scanner.
func argumentProtocolBatch(t testing.TB, p *ragel.Program, scanner *ragel.RegionScanner, parts [4][]byte) (flags [4]*httpProtocolFlags, stats ragel.RegionStats) {
	t.Helper()
	err := scanner.BeginOptionsOutputs(0, ragel.StreamOptions{SkipLegacyMaterialize: true}, ragel.RegionLimits{}, func(out ragel.RegionOutput) {
		i := out.Index()
		if i < 0 || i >= len(flags) || flags[i] != nil || out.Width() != len(parts[i]) {
			t.Fatalf("invalid protocol delivery lane=%d width=%d", i, out.Width())
		}
		value := argumentProtocolFlags(t, p.NumFlags(), out.Actions())
		flags[i] = &value
	})
	if err != nil {
		t.Fatal(err)
	}
	for i, part := range parts {
		if len(part) == 0 {
			continue
		}
		if ok, err := scanner.Push(i, part); err != nil || !ok {
			t.Fatalf("protocol lane %d accepted=%t err=%v", i, ok, err)
		}
	}
	stats, err = scanner.Finish()
	if err != nil || stats.Skipped != 0 || stats.Seen != stats.Scanned {
		t.Fatalf("protocol delivery %+v: %v", stats, err)
	}
	// Only inspect liveness, never read the borrowed spelling.
	if !reflect.ValueOf(scanner).Elem().FieldByName("data").IsZero() {
		t.Fatal("input retained after protocol scan")
	}
	return
}

func (r *argumentProtocol) batch(t testing.TB, parts [4][]byte) ([4]*httpProtocolFlags, ragel.RegionStats) {
	t.Helper()
	// The independent reference keeps its original 2048-byte entity
	// window. Bind that same declared input to the batch, without
	// truncating other roles or using a sampled window as a body.
	parts[2] = parts[2][:min(len(parts[2]), plans.ProtocolBodyWindow)]
	return argumentProtocolBatch(t, r.declarations.requestProg, r.scanner, parts)
}

//go:build minirehs_regions

package secvec

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

type argumentRecordTracks struct {
	views [3]argumentRecordLabels
}

const (
	argumentRecordWire = iota
	argumentRecordNormalized
	argumentRecordTransfer
)

// Drive two independent source views: the encoded label and, if valid,
// its derived bytes. Only the latter enters the record plan.
func captureArgumentRecord(t testing.TB, scanner *ragel.RegionScanner, src []byte) (tracks argumentRecordTracks) {
	t.Helper()
	l := &tracks.views[argumentRecordTransfer]
	var data [4096]byte
	f, _ := recordLabel.DecodeFormLabel(src, data[:])
	if !l.acceptTransfer(len(src), f) {
		return
	}
	deliveries := 0
	err := scanner.BeginOptionsOutputs(0, ragel.StreamOptions{}, ragel.RegionLimits{}, func(out ragel.RegionOutput) {
		deliveries++
		if out.Index() != argumentRecordTransfer {
			t.Fatalf("wrong derived label index %d", out.Index())
		}
		view, ready := recordForms.Capture(out.Facts(), ragel.ViewSpec{Kind: ragel.ViewRaw})
		classes, subscribed := out.Literals(ragel.TrackRaw).Classes(argumentRecordShapes)
		tracks.views[out.Index()].capture(out.Width(), view, classes, ready && subscribed)
	})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := scanner.Push(argumentRecordTransfer, data[:f.Written]); err != nil || !ok {
		t.Fatalf("derived label rejected: %v", err)
	}
	stats, err := scanner.Finish()
	clear(data[:f.Written])
	if err != nil || deliveries != 1 || stats.Scanned != 1 || stats.Bytes != f.Written {
		t.Fatalf("label deliveries=%d stats=%+v err=%v", deliveries, stats, err)
	}
	return
}

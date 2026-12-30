//go:build minirehs_regions

package secvec

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sync"
	"testing"
	"time"
)

func publishEdge(t testing.TB, e *HTTPEdge, f edgeFixture) {
	t.Helper()
	var w HTTPRegionWorkspace
	defer w.Close()
	if err := e.Stage(f.approval); err != nil {
		t.Fatal(err)
	}
	v := f.approval.model.version
	if _, _, err := e.Seal(); err != ErrEdgeVersion {
		t.Fatal("exported shadow")
	}
	if r, err := e.DetectInto(f.raw, nil, &w); err != nil || !r.ShadowResolved || r.ShadowVersion != v {
		t.Fatal("shadow", v, err)
	}
	if err := e.Promote(v); err != nil {
		t.Fatal("promote", err)
	}
}

func TestEdgeContentRevision(t *testing.T) {
	current := testEdge(t, "pin")
	open := func(r ContentRevision) *HTTPEdge {
		e, err := NewHTTPEdgeWithContent("pin", [32]byte{7}, current.cfg, r)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	if _, err := NewHTTPEdgeWithContent("pin", [32]byte{7}, current.cfg, 0); err == nil {
		t.Fatal("created edge with unknown content weights")
	}
	old := open(ContentV1)
	if open(ContentV2).domain != current.domain || old.domain == current.domain || old.model == current.model {
		t.Fatal("classifier and checkpoint identity disagree")
	}
	// A new shape must not silently repartition the first release.
	body := "{used} / {max} rows"
	raw := []byte(fmt.Sprintf("POST /log HTTP/1.1\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n%s", len(body), body))
	var w HTTPRegionWorkspace
	defer w.Close()
	for _, edge := range []*HTTPEdge{old, current} {
		_, o, err := edge.CaptureInto(raw, nil, &w)
		if err != nil || o.Fields() == 0 {
			t.Fatalf("capture: %d %v", o.Fields(), err)
		}
		found := false
		for _, p := range o.fields {
			found = found || ContentShape(p.branch>>16)&ShapeQuantityLabel != 0
		}
		if found != (edge == current) {
			t.Fatal("shape escaped revision", edge == current, found)
		}
	}
	publishEdge(t, old, prepareEdge(t, old, EdgeProfile, 7))
	image, mark, err := old.Seal()
	if err != nil {
		t.Fatal(err)
	}
	if err := current.Restore(image, mark); err == nil || current.Status().Live != 0 {
		t.Fatal("accepted state from a different classifier")
	}
	pinned := open(ContentV1)
	if err := pinned.Restore(image, mark); err != nil || pinned.Status().Live != 7 {
		t.Fatal("pinned restore", err)
	}
}

func TestEdgeImageBoundsAndExpiry(t *testing.T) {
	edge := testEdge(t, "expiry")
	f := prepareEdge(t, edge, EdgeProfile, 4)
	m := *f.approval.model
	m.until = time.Now().Unix() - 1
	if err := edge.Stage(&EdgeApproval{&m}); err != ErrEdgeVersion {
		t.Fatal("staged expired")
	}
	if err := edge.Stage(f.approval); err != nil || edge.Rollback(4) != nil || edge.Promote(4) != ErrEdgeVersion {
		t.Fatal("cancel", err)
	}
	edge.state.Store(&edgeState{live: &m, floor: 4})
	var w HTTPRegionWorkspace
	defer w.Close()
	if r, err := edge.DetectInto(f.raw, nil, &w); err != nil || r.Resolved || !r.Review() || r.Version != 0 {
		t.Fatal("expired model used", err)
	}
	for _, method := range []EdgeMethod{0, 3} {
		if _, err := f.l.Train(method, 5, time.Now().Add(time.Hour)); err == nil {
			t.Fatal("invalid method")
		}
	}
	good := appendEdgeModel(nil, f.approval.model)
	for i := 0; i < len(good); i++ {
		b := good[:i]
		if _, err := edge.readModel(&b); err == nil {
			t.Fatal("truncated model accepted", i)
		}
	}
	for _, mutate := range []func([]byte){
		func(b []byte) { b[0] = 7 },
		func(b []byte) { binary.LittleEndian.PutUint64(b[1:], 0) },
		func(b []byte) { binary.LittleEndian.PutUint32(b[17:], EdgeMaxFields+1) },
		func(b []byte) { b[21+16] = 0 },
		func(b []byte) { b[21+24] = 255; b[21+56] = 0 },
		func(b []byte) { binary.LittleEndian.PutUint32(b[21+120:], 0) },
	} {
		bad := bytes.Clone(good)
		mutate(bad)
		if _, err := edge.readModel(&bad); err == nil {
			t.Fatal("bad internal record")
		}
	}
}

func TestEdgeAtomicReleases(t *testing.T) {
	e := testEdge(t, "race")
	f := prepareEdge(t, e, EdgeIncremental, 1)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var w HTTPRegionWorkspace
			defer w.Close()
			<-start
			for j := 0; j < 200; j++ {
				r, err := e.DetectInto(f.raw, nil, &w)
				if err != nil || !r.Base.Review || r.Resolved != (r.Version != 0) || r.ShadowResolved != (r.ShadowVersion != 0) {
					t.Error("torn release", err)
					return
				}
				if j%11 == 0 {
					s := e.Status()
					if s.Live > s.HighWater || s.Shadow > s.HighWater {
						t.Error("invalid status")
					}
				}
			}
		}()
	}
	close(start)
	for i := uint64(1); i <= 24; i++ {
		m := *f.approval.model
		m.version = 3 * i
		release := f
		release.approval = &EdgeApproval{&m}
		publishEdge(t, e, release)
		if i%2 == 0 && e.Rollback(m.version) != nil {
			t.Fatal("concurrent rollback failed")
		}
	}
	wg.Wait()
}

func FuzzEdgeRecord(f *testing.F) {
	e := testEdge(f, "fuzz")
	fixture := prepareEdge(f, e, EdgeProfile, 1)
	f.Add(appendEdgeModel(nil, fixture.approval.model))
	f.Add([]byte{0})
	f.Add([]byte{1, 255})
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 32768 {
			return
		}
		remaining := b
		m, err := e.readModel(&remaining)
		if err != nil {
			return
		}
		encoded := appendEdgeModel(nil, m)
		if len(encoded) != len(b)-len(remaining) {
			t.Fatal("incorrect frame length")
		}
		_, err = e.readModel(&encoded)
		if err != nil || len(encoded) != 0 {
			t.Fatal("invalid roundtrip", err)
		}
	})
}

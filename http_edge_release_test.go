//go:build minirehs_regions

package secvec

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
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

func TestEdgeCheckpoint(t *testing.T) {
	e := testEdge(t, "persist")
	f := prepareEdge(t, e, EdgeProfile, 7)
	publishEdge(t, e, f)
	g := prepareEdge(t, e, EdgeIncremental, 11)
	publishEdge(t, e, g)
	if s := e.Status(); s.Live != 11 || s.Previous != 7 || s.Shadow != 0 || s.HighWater != 11 {
		t.Fatal(s)
	}
	a, mark, err := e.Seal()
	if err != nil || mark != 11 || bytes.Contains(a, []byte("/prefs")) {
		t.Fatal(err, mark)
	}
	b, _, err := e.Seal()
	if err != nil || bytes.Equal(a, b) {
		t.Fatal("nonrandom checkpoint")
	}
	if s := fmt.Sprintf("%+v %#v", e, e); s != "secvec.HTTPEdge secvec.HTTPEdge" {
		t.Fatal("edge formatted internals")
	}
	fresh := testEdge(t, "persist")
	if fresh.Restore(a, 0) != ErrEdgeVersion || fresh.Restore(a, mark+1) != ErrEdgeVersion {
		t.Fatal("watermark bypass")
	}
	for i := range a {
		a[i] ^= 0x10
		if err := fresh.Restore(a, mark); err != ErrEdgeImage {
			t.Fatal("accepted corruption", i, err)
		}
		a[i] ^= 0x10
	}
	for _, config := range []func(*HTTPMultiConfig){
		func(c *HTTPMultiConfig) { c.MaxDecodeBytes++ }, func(c *HTTPMultiConfig) { c.Selection.MaxK++ },
		func(c *HTTPMultiConfig) { c.ContentDecoded = true }, func(c *HTTPMultiConfig) { c.Limits.MaxRegions++ },
	} {
		cfg := e.cfg
		config(&cfg)
		edge, err := NewHTTPEdge("persist", [32]byte{7}, cfg)
		if err != nil || edge.Restore(a, mark) != ErrEdgeImage {
			t.Fatal("incompatible config", err)
		}
	}
	other, err := NewHTTPEdge("persist", [32]byte{9}, e.cfg)
	if err != nil || other.Restore(a, mark) != ErrEdgeImage || testEdge(t, "other").Restore(a, mark) != ErrEdgeImage {
		t.Fatal("key or tenant confusion")
	}
	if err = fresh.Restore(a, mark); err != nil || fresh.Restore(a, mark) != ErrEdgeVersion {
		t.Fatal("restore", err)
	}
	var w HTTPRegionWorkspace
	defer w.Close()
	if r, err := fresh.DetectInto(g.raw, nil, &w); err != nil || !r.Resolved || r.Version != 11 {
		t.Fatal("inference after restart", err)
	}
	if fresh.Rollback(7) != ErrEdgeVersion || fresh.Rollback(11) != nil || fresh.Status().Live != 7 || fresh.Stage(g.approval) != ErrEdgeVersion {
		t.Fatal("rollback")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "model")
	next, err := fresh.Save(path)
	if err != nil || next <= mark {
		t.Fatal(err, next)
	}
	meta, err := os.Stat(path)
	if err != nil || meta.Mode().Perm() != 0600 {
		t.Fatal("permissions", err)
	}
	saved := testEdge(t, "persist")
	if saved.Restore(a, next) != ErrEdgeVersion || saved.Load(path, next) != nil || saved.Status().Live != 7 {
		t.Fatal("rollback durability")
	}
	if saved.Rollback(7) != nil || saved.Status().Live != 0 {
		t.Fatal("expected baseline")
	}
	if next, err = saved.Save(path); err != nil {
		t.Fatal("save tombstone", err)
	}
	last := testEdge(t, "persist")
	if last.Load(path, next) != nil || last.Status().Live != 0 || last.Stage(f.approval) != ErrEdgeVersion {
		t.Fatal("tombstone")
	}
	if err = os.Chmod(path, 0644); err != nil || testEdge(t, "persist").Load(path, next) != ErrEdgeImage {
		t.Fatal("open permissions", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatal("stale checkpoint")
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
		func(b []byte) { binary.LittleEndian.PutUint32(b[17:], maxEdgeFields+1) },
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

func FuzzEdgeGate(f *testing.F) {
	e := testEdge(f, "fuzz")
	control := prepareEdge(f, e, EdgeIncremental, 1)
	publishEdge(f, e, control)
	f.Add(control.raw)
	f.Add([]byte(edgeAlert))
	f.Add([]byte("GET /prefs HTTP/1.1\r\nHost: control.invalid\r\n\r\n"))
	var w, ref HTTPRegionWorkspace
	f.Cleanup(func() { w.Close(); ref.Close() })
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 32768 {
			return
		}
		if err := ref.SetEdgeSampleLimit(len(b) % 33); err != nil {
			t.Fatal(err)
		}
		a, err := e.DetectInto(b, nil, &w)
		c, o, sampleErr := e.CaptureInto(b, nil, &ref)
		if (err != nil) != (sampleErr != nil) {
			t.Fatal("sampling error divergence")
		}
		if err != nil {
			return
		}
		if a.Base.Outcome != c.Base.Outcome || a.Base.Alert != c.Base.Alert || a.Base.Review != c.Base.Review || a.Base.Incomplete != c.Base.Incomplete ||
			a.Base.Regions.Stats != c.Base.Regions.Stats || a.Base.Evidence != c.Base.Evidence || a.Base.Signals != c.Base.Signals ||
			a.Resolved != c.Resolved || a.Resolved != control.candidate.WouldResolve(o) {
			t.Fatal("serving and sampling diverged")
		}
		if a.Resolved && (!o.Eligible() || a.Base.Outcome != HTTPReviewPending || a.Base.Alert || a.Base.Incomplete || a.Base.Signals != 0 ||
			a.Base.Regions.CoverageIssues() != 0 || a.Base.Evidence.Kind != 0 || a.Base.ReviewFields != 1) {
			t.Fatal("protected evidence released")
		}
	})
}

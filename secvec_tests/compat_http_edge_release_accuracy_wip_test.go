//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"bytes"
	"fmt"
	"github.com/yaklang/secvec"
	"os"
	"path/filepath"
	"testing"
)

func TestEdgeCheckpoint(t *testing.T) {
	e := testEdge(t, "persist")
	f := prepareEdge(t, e, secvec.EdgeProfile, 7)
	publishEdge(t, e, f)
	g := prepareEdge(t, e, secvec.EdgeIncremental, 11)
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
	if fresh.Restore(a, 0) != secvec.ErrEdgeVersion || fresh.Restore(a, mark+1) != secvec.ErrEdgeVersion {
		t.Fatal("watermark bypass")
	}
	for i := range a {
		a[i] ^= 0x10
		if err := fresh.Restore(a, mark); err != secvec.ErrEdgeImage {
			t.Fatal("accepted corruption", i, err)
		}
		a[i] ^= 0x10
	}
	for _, config := range []func(*secvec.HTTPMultiConfig){
		func(c *secvec.HTTPMultiConfig) { c.MaxDecodeBytes++ }, func(c *secvec.HTTPMultiConfig) { c.Selection.MaxK++ },
		func(c *secvec.HTTPMultiConfig) { c.ContentDecoded = true }, func(c *secvec.HTTPMultiConfig) { c.Limits.MaxRegions++ },
	} {
		cfg := e.EffectiveConfig()
		config(&cfg)
		edge, err := secvec.NewHTTPEdge("persist", [32]byte{7}, cfg)
		if err != nil || edge.Restore(a, mark) != secvec.ErrEdgeImage {
			t.Fatal("incompatible config", err)
		}
	}
	other, err := secvec.NewHTTPEdge("persist", [32]byte{9}, e.EffectiveConfig())
	if err != nil || other.Restore(a, mark) != secvec.ErrEdgeImage || testEdge(t, "other").Restore(a, mark) != secvec.ErrEdgeImage {
		t.Fatal("key or tenant confusion")
	}
	if err = fresh.Restore(a, mark); err != nil || fresh.Restore(a, mark) != secvec.ErrEdgeVersion {
		t.Fatal("restore", err)
	}
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	if r, err := fresh.DetectInto(g.raw, nil, &w); err != nil || !r.Resolved || r.Version != 11 {
		t.Fatal("inference after restart", err)
	}
	if fresh.Rollback(7) != secvec.ErrEdgeVersion || fresh.Rollback(11) != nil || fresh.Status().Live != 7 || fresh.Stage(g.approval) != secvec.ErrEdgeVersion {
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
	if saved.Restore(a, next) != secvec.ErrEdgeVersion || saved.Load(path, next) != nil || saved.Status().Live != 7 {
		t.Fatal("rollback durability")
	}
	if saved.Rollback(7) != nil || saved.Status().Live != 0 {
		t.Fatal("expected baseline")
	}
	if next, err = saved.Save(path); err != nil {
		t.Fatal("save tombstone", err)
	}
	last := testEdge(t, "persist")
	if last.Load(path, next) != nil || last.Status().Live != 0 || last.Stage(f.approval) != secvec.ErrEdgeVersion {
		t.Fatal("tombstone")
	}
	if err = os.Chmod(path, 0644); err != nil || testEdge(t, "persist").Load(path, next) != secvec.ErrEdgeImage {
		t.Fatal("open permissions", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatal("stale checkpoint")
	}
}

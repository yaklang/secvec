//go:build minirehs_regions

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"testing"

	s "github.com/yaklang/secvec"
	"github.com/yaklang/secvec/internal/offline"
)

func fixture(t testing.TB, dir, name string, first, n int) {
	t.Helper()
	var frames, meta bytes.Buffer
	for i := 0; i < n; i++ {
		b := offline.EdgeListControl(first + i)
		id := uint32(i)
		ev := event{ID: &id, Tenant: "test", SHA: fmt.Sprintf("%x", sha256.Sum256(b)), Drift: "stable",
			Source: fmt.Sprint(i % 2), Group: fmt.Sprint(first + i), Label: "benign", Scope: "offline_synthetic_control"}
		if err := json.NewEncoder(&meta).Encode(ev); err != nil {
			t.Fatal(err)
		}
		frames.Write(binary.BigEndian.AppendUint32(nil, id))
		frames.WriteByte(0)
		frames.Write(binary.BigEndian.AppendUint32(nil, uint32(len(b))))
		frames.Write(b)
	}
	suffix := ".events.jsonl"
	if name == "train" || name == "learn" {
		suffix = ".feedback.jsonl"
	}
	for ext, b := range map[string][]byte{".bin": frames.Bytes(), suffix: meta.Bytes()} {
		if err := os.WriteFile(filepath.Join(dir, name+ext), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestOccurrenceAndTimeWindows(t *testing.T) {
	ev := event{Route: "route", Field: "field-898f5e1038e56978", Slot: "json"}
	f := s.HTTPRegion{Location: s.LocBody, Name: "part"}
	q := []s.HTTPFieldTrace{{Location: s.LocBody, Container: "json", Name: "part", Component: "value", Occurrence: 1}}
	if !focus(&f, ev, q) || focus(&f, ev, nil) {
		t.Fatal("alias scheme was ignored")
	}
	q[0].Occurrence = 0
	if focus(&f, ev, q) {
		t.Fatal("matched a sibling")
	}
	q[0].Occurrence = 1
	q[0].Component = "pair"
	if focus(&f, ev, q) {
		t.Fatal("mixed key/value mistaken for isolated value")
	}
	ev.Field = "field-247de9b6d575f6ea"
	if !focus(&f, ev, nil) {
		t.Fatal("legacy alias")
	}
	dir := t.TempDir()
	fixture(t, dir, "learn", 0, 40)
	fixture(t, dir, "observe", 100, 4)
	fixture(t, dir, "validation", 200, 4)
	opt := options{dir: dir, train: "learn", sizes: "0,10,25,40", observe: true, eval: "validation", occurrences: true}
	r, err := run(opt, nil)
	if err != nil || !r.Occurrences || r.TrainingWindow != "learn" || r.Inputs["learn"].Rows != 40 {
		t.Fatal("alternate training window", err)
	}
	fixture(t, dir, "validation", 100, 4)
	if _, err = run(opt, nil); err == nil {
		t.Fatal("accepted previously observed evaluation rows")
	}
}

func TestMetadataJoin(t *testing.T) {
	dir := t.TempDir()
	fixture(t, dir, "train", 0, 3)
	fixture(t, dir, "validation", 100, 2)
	opt := options{dir: dir, sizes: "0,2", eval: "validation"}
	name := filepath.Join(dir, "train.feedback.jsonl")
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{
		bytes.Replace(b, []byte("benign"), []byte("attack"), 1),
		bytes.Replace(b, []byte("offline_synthetic_control"), []byte("unknown"), 1),
		bytes.Replace(b, []byte(`"id":1`), []byte(`"id":3`), 1),
		bytes.Replace(b, []byte(`"input_sha256":"`), []byte(`"input_sha256":"a`), 1),
		append(bytes.Clone(b), []byte("{}\n")...), b[:len(b)/2],
	} {
		if err = os.WriteFile(name, bad, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err = run(opt, nil); err == nil {
			t.Fatal("accepted broken metadata join")
		}
	}
}

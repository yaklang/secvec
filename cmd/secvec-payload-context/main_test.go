//go:build secvec_training

package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/yaklang/secvec/internal/offline"
)

func TestContextExportDoesNotUseLabels(t *testing.T) {
	const offset = 8
	const n = 8 + 136*4
	var in, out bytes.Buffer
	for _, y := range []byte{0, 1} {
		b := binary.BigEndian.AppendUint32(nil, 42)
		b = binary.BigEndian.AppendUint32(append(b, y), 4)
		in.Write(b)
		in.WriteString("item")
	}
	if err := encode(&in, &out); err != nil {
		t.Fatal(err)
	}
	b := out.Bytes()
	if len(b) != offset+n*2 || string(b[:8]) != "SVCTXF01" {
		t.Fatal("invalid record width")
	}
	l, r := b[8:8+n], b[8+n:]
	if binary.LittleEndian.Uint32(l) != 42 || l[4] != 0 || r[4] != 1 || !bytes.Equal(l[8:], r[8:]) || !bytes.Equal(l[n-24:], make([]byte, 24)) {
		t.Fatal("feature schema or label dependence")
	}
	for _, bad := range [][]byte{{0}, {0, 0, 0, 1, 0, 0, 0, 0, 0}, {0, 0, 0, 2, 1, 0, 0, 0, 2, 'a'}} {
		if err := encode(bytes.NewReader(bad), &out); err == nil {
			t.Error("invalid observation accepted")
		}
	}
}

func TestSeedMembership(t *testing.T) {
	var first seedManifest
	for i, data := range [][]byte{release, releaseV2} {
		var out bytes.Buffer
		if err := builtinSeed(&out, data); err != nil || out.Len() == 0 {
			t.Fatalf("v%d seed: %v", i+1, err)
		}
		out.Reset()
		if err := builtinSeed(&out, bytes.ReplaceAll(data, []byte("mask_lsb_first"), []byte("missing"))); err == nil || out.Len() != 0 {
			t.Fatal("missing selection published data")
		}
		var v seedManifest
		if err := json.Unmarshal(data, &v); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = v
			continue
		}
		if v.Builtin.SHA256 != first.Builtin.SHA256 || v.Builtin.Rows != first.Builtin.Rows || bytes.Equal(v.Builtin.Mask, first.Builtin.Mask) {
			t.Fatal("v2 must use a strict subset of the v1 split")
		}
		for j, b := range v.Builtin.Mask {
			if b&^first.Builtin.Mask[j] != 0 {
				t.Fatal("introduced a training frame outside the original selection")
			}
		}
	}
}

func TestFamilyMembership(t *testing.T) {
	var frames, meta bytes.Buffer
	if err := builtinSeed(&frames, releaseV2); err != nil {
		t.Fatal(err)
	}
	if err := builtinSelection(&meta, releaseV2, true); err != nil {
		t.Fatal(err)
	}
	var byID map[uint32]string
	if err := json.Unmarshal(meta.Bytes(), &byID); err != nil || len(byID) == 0 {
		t.Fatal("missing family labels", err)
	}
	for frames.Len() > 0 {
		f, err := offline.ReadFrame(&frames, 128<<20, nil)
		if err != nil {
			t.Fatal(err)
		}
		label, ok := byID[f.ID]
		if ok != (f.Label == 1) || ok && label == "" {
			t.Fatalf("wrong family membership for frame %d", f.ID)
		}
		delete(byID, f.ID)
	}
	if len(byID) != 0 {
		t.Fatal("family label outside selected membership")
	}
	meta.Reset()
	if err := builtinSelection(&meta, bytes.ReplaceAll(releaseV2, []byte("sha256"), []byte("_ignored")), true); err == nil || meta.Len() != 0 {
		t.Fatal("published metadata without verifying corpus")
	}
}

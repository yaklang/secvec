//go:build secvec_training

package main

import (
	"bytes"
	"encoding/binary"
	"testing"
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
	var out bytes.Buffer
	if err := builtinSeed(&out, release); err != nil || out.Len() == 0 {
		t.Fatalf("seed: %v", err)
	}
	out.Reset()
	if err := builtinSeed(&out, bytes.ReplaceAll(release, []byte("mask_lsb_first"), []byte("missing"))); err == nil || out.Len() != 0 {
		t.Fatal("missing selection published data")
	}
}

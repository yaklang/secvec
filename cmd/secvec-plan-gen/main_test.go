package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"math"
	"math/bits"
	"os"
	"path/filepath"
	"testing"

	"github.com/yaklang/secvec/internal/featureplan"
)

func count(m featureplan.FeatureMask) int {
	n := 0
	for _, x := range m {
		n += bits.OnesCount64(x)
	}
	return n
}

func TestAssets(t *testing.T) {
	files, err := filepath.Glob("../../assets/*.sv*")
	if err != nil || len(files) < 15 {
		t.Fatalf("assets: %v, %v", files, err)
	}
	encoded, err := generate(files, false)
	if err != nil {
		t.Fatal(err)
	}
	var a []asset
	if err := json.Unmarshal(encoded, &a); err != nil || len(a) != len(files) {
		t.Fatalf("bad output: %v", err)
	}
	want := map[string]int{"SVHRNK01": 26, "SVHREQ01": 142, "SVHTTP01": 89, "SVHVAL01": 117, "SVHREV01": 91}
	for i, x := range a {
		for k, p := range x.Consumers {
			if n, ok := want[k]; ok && count(p.Mask) != n {
				t.Errorf("%s: got %d, want %d", k, count(p.Mask), n)
			}
			if len(p.First) == 0 {
				continue
			}
			seen := featureplan.New(p.Width)
			for _, g := range p.First {
				for _, col := range g {
					j := int(col)
					if j >= p.Width || seen.Has(j) || !p.Mask.Has(j) {
						t.Fatalf("%s: invalid first use of %d", x.Name, j)
					}
					seen.Set(j)
				}
			}
			if count(seen) != count(p.Mask) {
				t.Fatalf("%s: incomplete plan", x.Name)
			}
		}
		b, err := os.ReadFile(files[i])
		if err != nil {
			t.Fatal(err)
		}
		b[len(b)-1] ^= 1
		if _, err = analyze(b); err == nil {
			t.Errorf("%s: accepted corrupt model", files[i])
		}
	}
	a1, err := generate(files, true)
	if err != nil {
		t.Fatal(err)
	}
	a2, err := generate(files, true)
	if err != nil || !bytes.Equal(a1, a2) {
		t.Fatal("non-deterministic Go output", err)
	}
}

// Generate a complete three-replica fixture with different columns.
// Include 255, which is an ordinary coordinate in the wide format.
func teacherFixture() []byte {
	le := binary.LittleEndian
	seal := func(body []byte) []byte { h := sha256.Sum256(body); return append(body, h[:]...) }
	b := le.AppendUint32([]byte("SVSEMR01"), 3)
	for _, v := range []float64{-1, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0} {
		b = le.AppendUint64(b, math.Float64bits(v))
	}
	add := func(magic string, width, feature uint16) {
		f := le.AppendUint16([]byte(magic), width)
		f = le.AppendUint16(f, 1)
		f = append(f, make([]byte, 32)...)
		f = append(f, 3)
		f = le.AppendUint16(f, feature)
		f = append(f, 1, 2)
		f = le.AppendUint64(f, 0)
		for range 2 {
			f = le.AppendUint16(f, featureplan.Leaf)
			f = append(f, make([]byte, 10)...)
		}
		f = seal(f)
		b = le.AppendUint32(b, uint32(len(f)))
		b = append(b, f...)
	}
	for _, kind := range []string{"SVSEST01", "SVSEXP01"} {
		for j := range 3 {
			add(kind, 384, uint16(254+j))
		}
	}
	for j := range 192 {
		b = le.AppendUint16(b, uint16(3904+j))
	}
	add("SVSEMIX1", 576, 575)
	b = append(b, make([]byte, 8*(1+4096))...)
	return seal(b)
}

func TestTeacher(t *testing.T) {
	b := teacherFixture()
	p, err := analyze(b)
	if err != nil {
		t.Fatal(err)
	}
	if !p["SVSEST01_1"].Mask.Has(255) || !p["SVSEXP01_2"].Mask.Has(256) || !p["joint"].Mask.Has(575) ||
		count(p["linear_grams"].Mask) != 4096 || !p["joint_grams"].Mask.Has(4095) || count(p["joint_grams"].Mask) != 1 {
		t.Fatal("replica, projection or normalization demand lost")
	}
	for _, n := range []int{0, 7, 12, 132, 256, len(b) - 1} {
		if _, err = analyze(b[:n]); err == nil {
			t.Fatalf("accepted %d bytes", n)
		}
	}
	b[168] ^= 1
	h := sha256.Sum256(b[:len(b)-32])
	copy(b[len(b)-32:], h[:])
	if _, err = analyze(b); err == nil {
		t.Fatal("accepted damaged nested frame")
	}
}

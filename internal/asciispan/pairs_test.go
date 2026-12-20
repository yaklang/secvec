package asciispan

import (
	"math/rand"
	"testing"
)

func TestPairBlocks(t *testing.T) {
	var rows [256]uint64
	rng := rand.New(rand.NewSource(395))
	for base := 0; base < 128; base += 64 {
		for j := 0; j < 8; j++ {
			rows[base+j] = rng.Uint64()
		}
		for j := 8; j < 64; j++ {
			rows[base+j] = rows[base+(j%8)]
		}
	}
	p := NewPairs(&rows)
	if !pairBlocks {
		if p != nil {
			t.Fatal("block scanner on unsupported platform")
		}
		return
	}
	if p == nil {
		t.Fatal("valid pair table rejected")
	}
	check := func(data []byte) {
		var n int
		var bits uint32
		for n+32 < len(data) && bits == 0 {
			for j := 0; j < 32; j++ {
				bits |= uint32(rows[data[n+j]]>>(data[n+j+1]&63)&1) << j
			}
			n += 32
		}
		got, mask := p.Scan(data)
		if got != n || mask != bits {
			t.Fatalf("len %d got %d/%08x, want %d/%08x", len(data), got, mask, n, bits)
		}
	}
	var buf [131]byte
	for n := range buf {
		check(buf[:n])
		rng.Read(buf[:n])
		check(buf[:n])
	}
	for j := range buf {
		buf[j] = 0xff
	}
	for pair := 0; pair < 65536; pair++ {
		i := 32 + pair%64
		buf[i], buf[i+1] = byte(pair>>8), byte(pair)
		check(buf[:i+2])
		check(buf[:])
		buf[i], buf[i+1] = 0xff, 0xff
	}
	// Both a ninth set and a non-ASCII first byte require scalar matching.
	rows[8] = 1
	if NewPairs(&rows) != nil {
		t.Fatal("accepted a ninth set")
	}
	rows[8] = rows[0]
	rows[255] = 1
	if NewPairs(&rows) != nil {
		t.Fatal("accepted non-ASCII start")
	}
}

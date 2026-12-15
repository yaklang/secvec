package asciispan

import (
	"math/rand"
	"testing"
)

func reference(t *Table, b []byte) (int, uint16) {
	var flags uint16
	for i, c := range b {
		v := t.scalar[c]
		if v&Stop != 0 {
			return i, flags
		}
		flags |= v
	}
	return len(b), flags
}

func TestASCIISpan(t *testing.T) {
	rng := rand.New(rand.NewSource(9812))
	var data [1024]byte
	for k := 0; k < 128; k++ {
		var classes [256]uint16
		for i := 0; i < 128; i++ {
			classes[i] = 1 << rng.Intn(15)
		}
		classes[k] |= Stop
		for i := 128; i < 256; i++ {
			classes[i] = classes[0]
		}
		table := New(classes)
		rng.Read(data[:])
		for i := 0; i < 132; i++ {
			off := i % 32
			n := off + (i + 29)
			buf := data[off:n:n]
			save := buf[i]
			buf[i] = byte(k)
			got, f := table.Scan(buf)
			want, wf := reference(table, buf)
			if got != want || f != wf {
				t.Fatalf("delim=%d offset=%d i=%d got=(%d,%04x) want=(%d,%04x)", k, off, i, got, f, want, wf)
			}
			buf[i] = save
		}
		for n := 0; n <= len(data); n++ {
			got, f := table.Scan(data[:n:n])
			want, wf := reference(table, data[:n:n])
			if got != want || f != wf {
				t.Fatalf("delim=%d n=%d got=(%d,%04x) want=(%d,%04x)", k, n, got, f, want, wf)
			}
		}
	}
}
func TestASCIISpanFlagBoundary(t *testing.T) {
	var classes [256]uint16
	classes['!'] = Stop
	classes['a'] = 1
	classes['x'] = 257
	classes['z'] = 16384
	table := New(classes)
	var data [256]byte
	for i := 0; i < len(data); i++ {
		for j := range data {
			data[j] = 'z'
		}
		for j := 0; j < i; j++ {
			data[j] = 'a'
		}
		if i > 0 {
			data[i-1] = 'x'
		}
		data[i] = '!'
		got, f := table.Scan(data[:])
		want, wf := reference(table, data[:])
		if got != want || f != wf {
			t.Fatalf("i=%d got=%d,%04x want=%d,%04x", i, got, f, want, wf)
		}
	}
}

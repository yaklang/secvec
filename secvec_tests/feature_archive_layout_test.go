//go:build minirehs_regions

package secvec_tests

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/projector"
	"github.com/yaklang/secvec/vecplan"
)

func TestCommittedArchiveLayout(t *testing.T) {
	layout := vecplan.NewArchiveLayout(2048)
	b := ragel.NewBuilder()
	if err := layout.Declare(b); err != nil {
		t.Fatal(err)
	}
	dummy, err := ragel.CompileLiteralMask([]ragel.LiteralBit{{Text: "color"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := b.ObserveJSONMasks(4096, dummy); err != nil {
		t.Fatal(err)
	}
	prog, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer prog.Close()
	for _, p := range []*ragel.Program{prog, prog.PureGoView()} {
		rs, err := p.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		defer rs.Close()
		var got ragel.BinaryLayoutFacts
		var ok bool
		var v ragel.ViewSpec
		receive := func(o ragel.RegionOutput) { got, ok = layout.Capture(o.Facts(), v) }
		check := func(tag string, src []byte, view ragel.ViewKind, available, want bool) {
			t.Helper()
			v = ragel.ViewSpec{Kind: view}
			copyOf := bytes.Clone(src)
			ok = false
			if err := rs.BeginOptionsOutputs(0, ragel.StreamOptions{}, ragel.RegionLimits{}, receive); err != nil {
				t.Fatal(err)
			}
			if _, err := rs.Push(0, copyOf); err != nil {
				t.Fatal(err)
			}
			if _, err := rs.Finish(); err != nil {
				t.Fatal(err)
			}
			clear(copyOf)
			if ok != available || projector.ArchiveAnomaly(got) != want {
				t.Fatalf("%s available=%v result=%+v", tag, ok, got)
			}
		}
		a := make([]byte, 263)
		copy(a[257:], "ustar")
		a[156], a[157] = '1', 'n'
		check("exact", a, ragel.ViewRaw, true, true)
		check("short", a[:262], ragel.ViewRaw, true, false)
		a[259] = 'T'
		check("case", a, ragel.ViewRaw, true, false)
		a[259], a[157] = 't', 0
		check("empty", a, ragel.ViewRaw, true, false)
		check("text", []byte("LINKNAME=color typeflag=2"), ragel.ViewRaw, true, true)
		check("different view", []byte("linknam\\u0065=color typeflag=2"), ragel.ViewRaw, true, false)
		check("escaped", []byte("linknam\\u0065=color typeflag=2"), ragel.ViewJSON, true, true)
		local := make([]byte, 35)
		copy(local, "PK\x03\x04")
		local[26] = 5
		copy(local[30:], "../ab")
		check("range", local, ragel.ViewRaw, true, true)
		check("partial name", local[:34], ragel.ViewRaw, true, false)
		local[26] = 2
		check("straddled", local, ragel.ViewRaw, true, false)
		local[26] = 0
		two := append(bytes.Clone(local[:30]), local[:30]...)
		check("adjacent", two, ragel.ViewRaw, true, false)
		binary.LittleEndian.PutUint32(two[18:], 0xffffffff)
		check("overlap", two, ragel.ViewRaw, true, true)
		central := make([]byte, 46+22)
		copy(central, "PK\x01\x02")
		copy(central[46:], "PK\x05\x06")
		central[56] = 1
		check("reference", central, ragel.ViewRaw, true, false)
		central[62] = 1
		check("wrong offset", central, ragel.ViewRaw, true, true)
		check("partial trailer", central[:67], ragel.ViewRaw, true, false)
		check("budget", make([]byte, 2049), ragel.ViewRaw, false, false)
		check("reuse", make([]byte, 2048), ragel.ViewRaw, true, false)
	}
}

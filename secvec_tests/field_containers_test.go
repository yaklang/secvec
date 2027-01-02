//go:build minirehs_regions

package secvec_tests

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

func TestFieldContainerFacts(t *testing.T) {
	ref := vecplan.DestinationSyntax()
	formats := vecplan.CompileContainers(ref).Formats
	other := vecplan.CompileContainers(ref).Formats
	b := ragel.NewBuilder()
	if err := b.ObserveContainers(formats, true); err != nil {
		t.Fatal(err)
	}
	if err := b.ObserveContainers(other, true); err == nil {
		t.Fatal("ambiguous output binding")
	}
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	s, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	opaque := string([]byte{0xac, 0xed, 0, 5}) + "java.lang.String"
	token := base64.StdEncoding.EncodeToString([]byte(opaque))
	type item struct {
		input  string
		source ragel.ViewKind
		format ragel.WireFormatBits
		layer  uint8
	}
	cases := []item{
		{"  " + opaque + "\t", ragel.ViewRaw, ragel.WireFmtJava, 0},
		{"java.lang.String", ragel.ViewRaw, 0, 0},
		{"\\u003cabc\\u003e", ragel.ViewJSON, ragel.WireFmtXML, 0},
		{"\\u003cabc\\u003e", ragel.ViewRaw, 0, 0},
		{"ordinary text", ragel.ViewRaw, 0, 0},
		{"  " + token + " ", ragel.ViewRaw, ragel.WireFmtJava | ragel.WireFmtBase64Wrapped, 1},
		{"env=" + token, ragel.ViewRaw, ragel.WireFmtJava | ragel.WireFmtBase64Wrapped, 1},
		{"\\fYWJjZGVm", ragel.ViewJSON, 0, 0},
		{"\\tYWJjZGVm", ragel.ViewJSON, 0, 1},
		{"A short note", ragel.ViewRaw, 0, 0},
		{"value=!!tag", ragel.ViewRaw, ragel.WireFmtYAML, 0},
		{"first!", ragel.ViewRaw, 0, 0},
		{"!second", ragel.ViewRaw, 0, 0},
		{strings.Repeat("a", 130) + "\\u003cabc\\u003e", ragel.ViewJSON, 0, 0},
	}
	data := make([][]byte, len(cases))
	populated := make([]int, len(cases))
	got := make([]ragel.ContainerFacts, len(cases))
	var expired ragel.RegionOutput
	err = s.BeginOptionsOutputs(0, ragel.StreamOptions{EnableInlineDecode: true, MaxDecodeBytes: 16384}, ragel.RegionLimits{}, func(o ragel.RegionOutput) {
		i := o.Index()
		populated[i]++
		v := ragel.ViewSpec{Kind: cases[i].source}
		var ok bool
		if got[i], ok = formats.Containers(o, v); !ok || got[i].Status != 0 {
			t.Fatalf("slot %d not committed", i)
		}
		if _, ok = other.Containers(o, v); ok {
			t.Fatalf("slot %d used the wrong plan", i)
		}
		if x, ok := formats.Containers(o, v); !ok || x != got[i] {
			t.Fatalf("slot %d changed after delivery", i)
		}
		expired = o
	})
	if err != nil {
		t.Fatal(err)
	}
	for i, c := range cases {
		data[i] = []byte(c.input)
		if _, err = s.Push(i, data[i]); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = s.Finish(); err != nil {
		t.Fatal(err)
	}
	for _, src := range data {
		clear(src)
	}
	if _, ok := formats.Containers(expired, ragel.ViewSpec{Kind: ragel.ViewRaw}); ok {
		t.Fatal("expired delivery remained readable")
	}
	for i, c := range cases {
		f := got[i].Facts
		if populated[i] != 1 || f.Formats != c.format || f.Layer != c.layer {
			t.Fatalf("slot %d deliveries=%d format=%d layer=%d", i, populated[i], f.Formats, f.Layer)
		}
		if (f.MaskHits[vecplan.SlotJavaBenign][0] != 0) != (c.format&ragel.WireFmtJava != 0) {
			t.Fatalf("slot %d container-specific term escaped its gate", i)
		}
	}
}

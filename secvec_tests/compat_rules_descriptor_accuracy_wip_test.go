//go:build secvec_accuracy_wip

package secvec_tests

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"strings"
	"testing"
)

func TestDescriptorLiteral(t *testing.T) {

	name := "\x07Invoice"
	next := "\x12\x11\n"
	field := "\x07item_id\x18\x01\x20\x01\x28\x05\x52\x06itemId"
	qualified := "\x04item\x18\xac\x02\x20\x03\x28\x0b\x32\x0b.store.Item\x52\x04item"
	valid := []string{name + next, field + next, qualified + next, qualified + "\x1a\x80\x01\n", field + "\x3a\x20\n"}
	var cases []string
	for _, v := range valid {
		cases = append(cases, descriptorSource(v))
	}
	for _, reader := range literalReaders(t) {
		var r literalReading
		check := func(b string, want bool) {
			t.Helper()
			r = readLiteral(t, reader, []byte(b))
			if r.claim.RawDescriptor != want ||
				r.stats.HasDecoded && r.claim.DecodedDescriptor ||
				(r.profile.Shape&secvec.ShapeDescriptorLiteral != 0) != want {
				t.Fatalf("length %d expected match %t for %q", len(b), want, b)
			}
		}
		for _, v := range cases {
			check(v, true)
			check(v+"extra", false)
			check(v+"x\\n", false)
			check("extra"+v, false)
			check(v[:len(v)-2], false)
			check(strings.ReplaceAll(v, "\\", "%5C"), false)
			check(strings.Repeat(" ", 512)+v, false)
		}
		for _, v := range []string{
			"\x06Invoice" + next, "\x07invoIce" + next, name + "\x12\x01\n", name + "\x12\x83\x00\n",
			name + "\x12\xff\xff\x01\n", field + next + next,
			strings.Replace(field, "item_id", "item ad", 1) + next,
			strings.Replace(field, "itemId", "ItemId", 1) + next,
			strings.Replace(field, "\x18\x01", "\x18\x00", 1) + next,
			strings.Replace(field, "\x18\x01", "\x18\x80\x80\x80\x80\x02", 1) + next,
			strings.Replace(field, "\x28\x05", "\x28\x0b", 1) + next,
			strings.Replace(qualified, ".store.Item", "..tore.Item", 1) + next,
			strings.Replace(qualified, ".store.Item", ".store:Item", 1) + next,
		} {
			check(descriptorSource(v), false)
		}
		check("\\xzz"+cases[0][4:], false)
		check(cases[1], true)
		clean := secvec.DescriptorContext{ZeroChainHits: true}
		mixed := secvec.LiteralSignals{Active: 1 << (secvec.DimPrimCmdShellMeta - 24)}
		if !r.claim.ExplainsDescriptor(clean, secvec.LiteralSignals{}, secvec.ClassSuspiciousObfusc) ||
			r.claim.ExplainsDescriptor(clean, mixed, secvec.ClassSuspiciousObfusc) ||
			r.claim.ExplainsDescriptor(clean, secvec.LiteralSignals{}, secvec.ClassCMDi) {
			t.Fatal("unexpected scope for source literal")
		}
		clean.DominantChain = true
		if r.claim.ExplainsDescriptor(clean, secvec.LiteralSignals{}, secvec.ClassOpenRedirect) {
			t.Fatal("competing chain")
		}
		raw := []byte(cases[2])

		if testing.AllocsPerRun(100, func() {
			if err := reader.Scan(raw, func(a ragel.FlowActions) {
				if !r.claim.Capture(a) {
					panic("missing measurements")
				}
			}); err != nil || !r.claim.RawDescriptor {
				panic("descriptor scan failed")
			}
		}) != 0 {
			t.Fatal("scanning a descriptor allocated")
		}
	}
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range cases {
		d, err := m.DetectPayload([]byte(v))
		if err != nil || d.Alert || d.Review || d.Incomplete || d.ScannedBytes != len(v) {
			t.Errorf("%q: %+v, %v", v, d, err)
		}
	}
}

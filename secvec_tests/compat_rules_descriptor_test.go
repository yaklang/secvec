package secvec_tests

import (
	"strconv"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func descriptorSource(text string) string {
	q := strconv.Quote(text)
	return q[1 : len(q)-1]
}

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

func TestDescriptorDeclarationBoundaries(t *testing.T) {
	const (
		next    = "\x12\x19\n"
		nested  = "\x1a\x24\n"
		enum    = "\x08TAG_BLUE\x10\x00"
		field   = "\x05value\x18\x02\x20\x01\x28\x09"
		oneof   = "\x48\x00"
		name    = "\x52\x05value"
		mapping = "\x3a\x02\x38\x01"
	)
	valid := []string{
		enum + next, field + oneof + name + next, field + name + mapping + nested,
		field + name + "\x3a\x80\x01\n", field + "\x48\x7f" + name + nested,
	}
	invalid := []string{
		"\x08Tag_Blue\x10\x01" + next, enum + nested, enum + "\x00" + next,
		"\x08TAG_BLUE\x10\x80\x00" + next, "\x08TAG_BLUE\x10\x80" + next,
		field + "\x48\x80\x00" + name + next, field + oneof + oneof + name + next,
		field + name + oneof + next, field + oneof + next, field + oneof + name + mapping + nested,
		strings.Replace(field, "\x20\x01", "\x20\x03", 1) + oneof + name + next,
		strings.Replace(field, "\x18\x02", "\x18\x03", 1) + name + mapping + nested,
		strings.ReplaceAll(field+name, "value", "other") + mapping + nested,
		field + name + "\x3a\x02\x38\x02" + nested, field + name + "\x3a\x02\x39\x01" + nested,
		field + name + "\x3a\x01\x38\x01" + nested, field + name + mapping + next,
		field + name + mapping + nested + next,
	}

	for _, reader := range literalReaders(t) {
		var r literalReading
		check := func(b string, want bool) {
			t.Helper()
			r = readLiteral(t, reader, []byte(b))
			if r.claim.RawDescriptor != want {
				t.Fatalf("expected recognition %t for %q", want, b)
			}
		}
		for _, v := range valid {
			src := descriptorSource(v)
			check(src, true)
			check(src+"content", false)
			check(src+"content\\n", false)
			check(src[:len(src)-2], false)
		}
		for _, v := range invalid {
			check(descriptorSource(v), false)
		}
		clean := secvec.DescriptorContext{ZeroChainHits: true}
		for _, v := range []string{enum + next, field + oneof + name + next} {
			src := descriptorSource(v)
			check(src, true)
			if r.stats.NullBytes != 1 || r.stats.Freq[0] != 0 {
				t.Fatalf("missing escaped zero in %q", src)
			}
			for _, label := range []string{secvec.ClassSuspiciousObfusc, secvec.ClassPathTraversal, secvec.ClassXSS} {
				if !r.claim.ExplainsDescriptor(clean, secvec.LiteralSignals{}, label) {
					t.Fatalf("rejected %q as %s", src, label)
				}
				for _, d := range []int{secvec.DimPrimPathTraversal, secvec.DimPrimXSSTagDOM, secvec.DimPrimXSSEventProto, secvec.DimPrimCmdShellMeta} {
					mixed := secvec.LiteralSignals{Active: 1 << (d - 24)}
					if r.claim.ExplainsDescriptor(clean, mixed, label) {
						t.Fatalf("discounted primitive %d", d)
					}
				}
			}
			check(strings.Replace(src, "\\x00", "\x00", 1), false)
			check(strings.Replace(src, "\\x00", "%00", 1), false)
		}
	}
}

package secvec

import (
	"strconv"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func descriptorSource(text string) string {
	q := strconv.Quote(text)
	return q[1 : len(q)-1]
}

func TestDescriptorLiteral(t *testing.T) {
	e := getRulesEngine()
	name := "\x07Invoice"
	next := "\x12\x11\n"
	field := "\x07item_id\x18\x01\x20\x01\x28\x05\x52\x06itemId"
	qualified := "\x04item\x18\xac\x02\x20\x03\x28\x0b\x32\x0b.store.Item\x52\x04item"
	valid := []string{name + next, field + next, qualified + next, qualified + "\x1a\x80\x01\n", field + "\x3a\x20\n"}
	var cases []string
	for _, v := range valid {
		cases = append(cases, descriptorSource(v))
	}
	for _, p := range []*ragel.Program{e.prog, e.prog.PureGoView()} {
		sc, err := p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		check := func(b string, want bool) {
			t.Helper()
			if _, err := p.ScanStream([]byte(b), 0, summaryStreamOptions(e, len(b)), sc); err != nil {
				t.Fatal(err)
			}
			if sc.TrackHasFlag(ragel.TrackRaw, e.flags.descriptorLiteral) != want ||
				sc.Stats.HasDecoded && sc.TrackHasFlag(ragel.TrackDecoded, e.flags.descriptorLiteral) ||
				(describeContent(e, sc, summaryDecodeBytes, ContentCompact).Shape&ShapeDescriptorLiteral != 0) != want {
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
		clean := segmentSummary{zeroChainHits: true, dominantChainID: -1}
		mixed := payloadCues{active: 1 << (DimPrimCmdShellMeta - 24)}
		if !descriptorCollision(sc, &clean, payloadCues{}, ClassSuspiciousObfusc) ||
			descriptorCollision(sc, &clean, mixed, ClassSuspiciousObfusc) ||
			descriptorCollision(sc, &clean, payloadCues{}, ClassCMDi) {
			t.Fatal("unexpected scope for source literal")
		}
		clean.dominantChainID = 0
		if descriptorCollision(sc, &clean, payloadCues{}, ClassOpenRedirect) {
			t.Fatal("competing chain")
		}
		raw := []byte(cases[2])
		opts := summaryStreamOptions(e, len(raw))
		if testing.AllocsPerRun(100, func() {
			if _, err := p.ScanStream(raw, 0, opts, sc); err != nil || !sc.TrackHasFlag(ragel.TrackRaw, e.flags.descriptorLiteral) {
				panic("descriptor scan failed")
			}
		}) != 0 {
			t.Fatal("scanning a descriptor allocated")
		}
	}
	m, err := DefaultPayloadModel()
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

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"testing"
)

func TestPayloadDispositionBeforeRank(t *testing.T) {
	_, e := declaredPayload()
	pass := Prediction{Label: ClassBenignStructured, Credibility: .99}
	review := Prediction{Label: ClassXSS, IsAttack: true, Credibility: .68}
	evidence := segmentSummary{span: SegmentSpan{Start: 2, End: 14}, dominantChainID: int(e.ids.sqlSelectFrom), unfencedAtkScore: .55, needleRelFrom: 0, needleRelTo: 4}
	strong := evidence
	strong.unfencedAtkScore = 1
	// The model and the chain are independent channels. Keep the benign
	// prediction intact when presenting the stronger chain evidence.
	contractBehavior(t, []byte("select words"), func(i *contractInterval) {
		decide := func(index int, sum segmentSummary, p Prediction) PayloadDetection {
			delivery := i.event
			delivery.Index = index
			delivery.Span.Start, delivery.Span.End = sum.span.Start, sum.span.End
			i.z.seed.sum = sum
			d, _ := i.z.intervalDecision(delivery, p, &i.vector)
			return d
		}
		a := decide(0, strong, pass)
		b := decide(1, evidence, review)
		// Disposition must win in both insertion orders.
		ar, br := a.WindowRank(strong.unfencedAtkScore), b.WindowRank(evidence.unfencedAtkScore)
		if !br.Supersedes(ar) || ar.Supersedes(br) {
			t.Errorf("pass displaced review: %+v / %+v", ar, br)
		}
		if got := b; !got.Review || got.Alert || got.Evidence.Index != 1 || got.Evidence.Localized || got.Evidence.ByteEnd != 14 || got.Evidence.DominantChain != "" {
			t.Fatalf("wrong disposition or unrelated evidence: %+v", got.Evidence)
		}
		veto := pass
		veto.AllowlistVetoed = true
		confirmed := i.z
		blocked := confirmed.confirmChain(decide(0, strong, veto), ClassSQLi)
		if blocked.WindowRank(strong.unfencedAtkScore).Supersedes(br) || !b.Review {
			t.Fatal("overrode allowlist")
		}
		// Confirm a chain without changing the model's benign label.
		candidate := confirmed.confirmChain(a, ClassSQLi)
		cr := candidate.WindowRank(strong.unfencedAtkScore)
		if !cr.Supersedes(br) || br.Supersedes(cr) {
			t.Error("confirmed chain lost to review")
		}
		if got := candidate; !got.Alert || got.Review || got.Source != PayloadFromChain || !got.Evidence.Localized || got.Evidence.ByteStart != 2 || got.Evidence.ByteEnd != 6 {
			t.Fatalf("lost evidence: %+v", got.Evidence)
		}
	})
}

func TestReactiveLiteralChecksumContext(t *testing.T) {
	prog, _ := declaredPayload()
	plan, err := standaloneActions()
	if err != nil {
		t.Fatal(err)
	}
	var sub ragel.ColumnSubscription
	opts := contractColumnOptions()
	opts.EnableMorpheme = true
	lane, err := prog.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lane.Close() })
	// Exercise the compiled statement grammar independent of model scores.
	for _, tc := range []struct {
		statement string
		want      bool
	}{
		{"echo crc32('sample');", true},
		{"PRINT  sha1(\"label\");", true},
		{" echo MD5 ( 'example' ) ; ", true},
		{"echo translate('label');", false},
		{"print sprintf('title');", false},
		{"echo sha1('sample')", false},
		{"format echo sha1('text');", false},
		{"echo sha1('text'); more", false},
		{"echo sha1('text');\n", false},
		{"echo crc32(value);", false},
		{"echo crc32();", false},
		{"echo crc32('');", false},
		{"echo crc32('x', 'y');", false},
		{"echo crc32('sample'); // comment", false},
		{"'echo' sha1('label');", false},
	} {
		raw := []byte(tc.statement)
		_, a, err := sub.Scan(prog, segmentLanguages(), raw, 0, opts, lane)
		if err != nil || a.Status() != 0 || !lane.MorphemeReady() || a.Statistics().BytesTotal != len(raw) {
			t.Fatalf("incomplete checksum subscription status=%v err=%v", a.Status(), err)
		}
		var z payloadIntervals
		z.plan, z.stats = plan, a.Statistics()
		var v PVec2x
		z.seed.sum, v = projectTestColumn(t, &z.coord, a, SegmentSpan{Kind: SegKindPlain, End: len(raw)}, SensitivityBalanced)
		got := plan.singleChecksum(a, &lane.Morpheme, z.seed.sum)
		if got != tc.want {
			t.Errorf("grammar %q got %t want %t", tc.statement, got, tc.want)
		}
		if got {
			ev := ragel.IntervalDelivery{Parent: a, Span: ragel.Partition{End: len(raw)}}
			for _, pred := range []Prediction{{Label: ClassCMDi, AllowlistVetoed: true, IsAttack: true, AttackProb: 1}, {Label: ClassCMDi, IsAttack: false}} {
				r, _ := z.intervalDecision(ev, pred, &v)
				if r.Alert || r.Incomplete {
					t.Errorf("invalid model support yielded alert or failed projection: %+v", r)
				}
			}
		}
	}
}

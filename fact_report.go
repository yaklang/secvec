package secvec

import (
	"slices"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/projector"
)

// The optional report subscribes to the same interval reductions as the
// embedding. It keeps scores and detached results, never actions or slices
// into the current message. A zero limit disables this subscriber.
type documentProjection struct {
	documentRequest
	out    DocumentReport
	failed bool
	scores [][4]float32
	order  []float32
	lists  [4]findingList
}

type findingList struct {
	items     []reportCandidate
	truncated bool
}

type reportCandidate struct {
	finding SegmentFinding
	missing projector.Requirement
}

type documentRequest struct {
	// Only a model requesting an ordered residual subscribes to this product.
	ordered *lexicalSignal
	// Only enabled for source-linked driver explanations.
	operators *operatorEvidence
	// Set only by callers requesting the pre-distribution model columns.
	selected *PVec2x
	limit    int
	findings bool
	// Decision telemetry only counts intervals left unread or reused.
	// Attaching evidence must not change the meaning of that counter.
	scanTruncationOnly bool
}

func projectDocument(data []byte, profile SensitivityProfile, req documentRequest) (DocumentReport, error) {
	if len(data) == 0 {
		return DocumentReport{DominantGenre: "prose"}, nil
	}
	if req.limit <= 0 {
		req.limit = DefaultTopNFindings
	}
	r := payloadColumns.Get().(*payloadColumn)
	d := &r.report
	d.documentRequest = req
	r.ordered = req.ordered != nil
	v, err := r.project(data, profile, false)
	if r.ordered && err == nil {
		req.ordered.keys = r.signal.keys
	}
	r.ordered = false
	rep := d.out
	if err == nil && (d.failed || rep.SegmentCount == 0) {
		err = ErrProjectionUnavailable
	}
	d.reset()
	payloadColumns.Put(r)
	if err != nil {
		return DocumentReport{}, err
	}
	rep.AggregatedVec = v
	return rep, nil
}

func (d *documentProjection) reset() {
	d.out = DocumentReport{}
	d.documentRequest, d.failed = documentRequest{}, false
	d.order, d.scores = d.order[:0], d.scores[:0]
	for k := range d.lists {
		l := &d.lists[k]
		l.truncated = false
		if cap(l.items) > 16 {
			l.items = nil
		} else {
			l.items = l.items[:0]
		}
	}
}

func newFinding(index int, ev *segmentSummary, lo, hi int, score float32, v PVec2x) SegmentFinding {
	f := SegmentFinding{Index: index, InCodeFence: ev.inCodeFence, ByteStart: lo, ByteEnd: hi, AttackScore: score, MaxChainDepth: ev.maxChainDepth, Vec: v}
	if ev.dominantChainID >= 0 {
		program, _ := declaredPayload()
		f.DominantChain = program.ChainName(ragel.ChainID(ev.dominantChainID))
	}
	return f
}

func (d *documentProjection) single(v *PVec2x, ev *segmentSummary, n, ops int, js, source, eff float32, genre string) {
	r := &d.out
	*r = DocumentReport{SegmentCount: 1, ScannedBytes: n, MinifiedJSCoherence: js, SourceCodeCoherence: source, DominantGenre: genre, OutlierContrast: eff}
	if !ev.inCodeFence && ops > 0 {
		perKB := float64(ops) * 1024 / float64(max(n, 64))
		r.OperatorDensity = clamp01(perKB / 24)
		r.HighDensityBomb = n >= 1024 && ops >= 28 && perKB >= 20
	}
	if ev.fencedAtkScore > 0 && ev.unfencedAtkScore < .45 {
		r.FencedAttackRatio = 1
	}
	if d.findings && eff >= .45 && genre == "attack" {
		lo, hi := 0, n
		if ev.needleRelFrom >= 0 && ev.needleRelTo > ev.needleRelFrom && int(ev.needleRelTo) <= n && n > 384 {
			lo, hi = max(0, int(ev.needleRelFrom)-48), min(n, int(ev.needleRelTo)+64)
		}
		r.Findings = []SegmentFinding{newFinding(0, ev, lo, hi, eff, *v)}
	}
}

// Preserve the first candidate for equal score and depth. Small Top-N
// requests are reduced online; larger ones use the plan's interval bound
// and are sorted only once, after the coherence gates resolve.
const inlineRanking = 8

func outranks(score, depth float32, prev *SegmentFinding) bool {
	return score > prev.AttackScore || score == prev.AttackScore && depth > prev.MaxChainDepth
}
func (d *documentProjection) admit(scores [4]float32, depth float32) uint8 {
	d.scores = append(d.scores, scores)
	if !d.findings {
		return 0
	}
	var keep uint8
	for k, score := range scores {
		if score < .18 {
			continue
		}
		l := &d.lists[k]
		if len(l.items) >= d.limit {
			l.truncated = true
			if d.limit <= inlineRanking && !outranks(score, depth, &l.items[d.limit-1].finding) {
				continue
			}
		}
		keep |= 1 << k
	}
	return keep
}

func (d *documentProjection) record(a ragel.FlowActions, local ragel.LocalWindow, ev *segmentSummary, i int, scores [4]float32, keep uint8, other intervalVector) {
	lo, hi := ev.span.Start, ev.span.End
	if !ev.inCodeFence && !ev.needleFromDecoded && hi-lo > 2400 && ev.needleRelFrom >= 0 && ev.needleRelTo > ev.needleRelFrom {
		left, right, ok := a.GroupBounds(int(ev.needleRelFrom), int(ev.needleRelTo))
		if !ok {
			// Missing coordinates invalidate the finding even when the
			// winning row replaces its secondary vector.
			lo, hi = 0, 0
		} else {
			lo, hi = lo+left, lo+right
		}
	}
	if d.operators != nil && !d.operators.whole && !d.operators.source {
		d.operators.observe(a, i, ev.span.Start, ev.span.End, lo, hi, local)
	}
	item := reportCandidate{newFinding(i, ev, lo, hi, 0, other.v), other.need}
	for k, score := range scores {
		if keep&(1<<k) == 0 {
			continue
		}
		item.finding.AttackScore = score
		l := &d.lists[k]
		if d.limit > inlineRanking {
			l.items = append(l.items, item)
			continue
		}
		if len(l.items) < d.limit {
			l.items = append(l.items, reportCandidate{})
		}
		j := len(l.items) - 1
		for j > 0 && outranks(score, ev.maxChainDepth, &l.items[j-1].finding) {
			l.items[j] = l.items[j-1]
			j--
		}
		l.items[j] = item
	}
}

func (d *documentProjection) multi(rep DocumentReport, k int, winner *PVec2x) {
	d.out = rep
	for _, v := range d.scores {
		d.order = append(d.order, v[k])
	}
	slices.Sort(d.order)
	n := len(d.order)
	d.out.OutlierContrast = d.order[n-1] - d.order[n/2]
	if winner == nil || !d.findings {
		return
	}
	l := &d.lists[k]
	if d.limit > inlineRanking {
		slices.SortFunc(l.items, func(a, b reportCandidate) int {
			x, y := &a.finding, &b.finding
			if outranks(x.AttackScore, x.MaxChainDepth, y) {
				return -1
			}
			if outranks(y.AttackScore, y.MaxChainDepth, x) {
				return 1
			}
			return x.Index - y.Index
		})
	}
	d.out.TopNTruncated = d.out.TopNTruncated || l.truncated && !d.scanTruncationOnly
	d.out.Findings = make([]SegmentFinding, min(d.limit, len(l.items)))
	for i := range d.out.Findings {
		f := l.items[i].finding
		if f.ByteStart >= f.ByteEnd {
			d.failed = true
		}
		if i == 0 {
			f.Vec = *winner
		} else if l.items[i].missing != 0 {
			d.failed = true
		}
		d.out.Findings[i] = f
	}
}

func (d *documentProjection) mapEvidence(o ragel.FlowOutput, spelling ragel.ActionSpelling) {
	r := &d.out
	width, ok := o.SpellingWidth()
	if !ok {
		d.failed = true
		return
	}
	if spelling.SourceWidth >= 16384 && width <= (spelling.SourceWidth-1)/4 && r.DominantGenre == "attack" {
		r.HighDensityBomb = true
	}
	if !spelling.Reduced && !spelling.Sampled {
		return
	}

	// A sampled spelling keeps the original operators; only the byte
	// coordinates have changed. A reduced spelling already delivered its
	// independent physical intervals through the source subscriber.
	if e := d.operators; e != nil && !e.source {
		for i := range e.spans {
			w := &e.spans[i]
			left, l := o.ActionSourceOffset(w.from)
			right, r := o.ActionSourceOffset(w.to)
			if !l || !r || left >= right {
				e.state |= ragel.Invalid
				break
			}
			w.from, w.to = left, right
		}
	}
	r.ScannedBytes, ok = o.ActionSourceOffset(r.ScannedBytes)
	if !ok {
		d.failed = true
		return
	}
	for i := range r.Findings {
		f := &r.Findings[i]
		start, a := o.ActionSourceOffset(f.ByteStart)
		end, b := o.ActionSourceOffset(f.ByteEnd)
		if !a || !b || start >= end {
			d.failed = true
			return
		}
		f.ByteStart, f.ByteEnd = start, end
	}
}

// AnalyzeDocumentSummary computes aggregate measurements with the default
// document budget and leaves the per-segment findings unsubscribed.
func AnalyzeDocumentSummary(data []byte, profile SensitivityProfile) (DocumentReport, error) {
	return projectDocument(data, profile, documentRequest{limit: DefaultTopNFindings})
}

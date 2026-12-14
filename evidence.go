package secvec

import "github.com/yaklang/minirehs/ragel"

// DriverEvidence links a completed operator chain to a white-box driver whose
// activation decreases when the reported source bytes are replaced with spaces.
type DriverEvidence struct {
	Driver           DimExplanation `json:"driver"`
	ByteStart        int            `json:"byte_start"`
	ByteEnd          int            `json:"byte_end"`
	Chain            string         `json:"chain"`
	Track            string         `json:"track"`
	ValueWithoutSpan float32        `json:"value_without_span"`
}

type PayloadEvidence struct {
	Prediction Prediction       `json:"prediction"`
	Evidence   []DriverEvidence `json:"evidence,omitempty"`
}

// ExplainPayloadEvidence2x is a diagnostic slow path. Offsets are half-open
// byte ranges in the original input. It reports raw and inline-decoded chain
// matches only where Ragel provides source coordinates and ablation confirms
// a decrease in a top white-box operator feature.
func ExplainPayloadEvidence2x(raw []byte, m *Model) PayloadEvidence {
	v := EmbedPayload2x(raw)
	report := PayloadEvidence{Prediction: m.predictWithPayload(v[:], raw, true, true)}
	drivers := make([]DimExplanation, 0, len(report.Prediction.TopDrivers))
	for _, d := range report.Prediction.TopDrivers {
		if d.Kind == InterpWhiteBox && ((d.Index >= DimPrimSQLDML && d.Index <= DimPrimPromptInj) ||
			(d.Index >= Dim2xSubSQLiUnionStack && d.Index <= Dim2xFormatProtoAnomaly) ||
			(d.Index >= Dim2xMultiPrimConfirm && d.Index <= Dim2xSubURLAuthorityRisk)) {
			drivers = append(drivers, d)
		}
	}
	if len(drivers) == 0 {
		return report
	}

	eng := getRulesEngine()
	ws := eng.acquireWorkspace()
	defer eng.releaseWorkspace(ws)
	var masked []byte
	inspect := func(start, end int, inFence bool) {
		seg := raw[start:end]
		var ctx ragel.ContextFlag
		if inFence {
			ctx = ragel.CtxCodeFenceMask
		}
		var summary segmentSummary
		span := SegmentSpan{Start: start, End: end, StartsFence: inFence}
		scanSegmentSummary(eng, ws, seg, span, ctx, &summary)
		for cid := ragel.ChainID(0); int(cid) < int(eng.ids.numAttackChains); cid++ {
			lastLo, lastHi := -1, -1
			for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
				if (tr == ragel.TrackDecoded && !ws.cv.hasDecoded) || ws.sc.TrackUnfencedHits(tr, cid) == 0 {
					continue
				}
				sf, st := ws.sc.TrackUnfencedSpan(tr, cid)
				if sf < 0 || st <= sf {
					continue
				}
				lo, hi := int(sf), int(st)
				track := "raw"
				if tr == ragel.TrackDecoded {
					lo, hi = ws.sc.NormRawRange(lo, hi)
					track = "decoded"
				}
				if lo < 0 || hi <= lo || hi > len(seg) || (lo == lastLo && hi == lastHi) {
					continue
				}
				lastLo, lastHi = lo, hi
				lo += start
				hi += start
				if masked == nil {
					masked = append([]byte(nil), raw...)
				}
				for i := lo; i < hi; i++ {
					masked[i] = ' '
				}
				without := EmbedPayload2x(masked)
				copy(masked[lo:hi], raw[lo:hi])
				for _, d := range drivers {
					if without[d.Index] < v[d.Index] {
						report.Evidence = append(report.Evidence, DriverEvidence{Driver: d, ByteStart: lo, ByteEnd: hi, Chain: eng.prog.ChainName(cid), Track: track, ValueWithoutSpan: without[d.Index]})
					}
				}
			}
		}
	}
	if len(raw) <= singleSegmentFastThreshold {
		inspect(0, len(raw), false)
	} else {
		for _, finding := range AnalyzeDocument(raw, SensitivityBalanced).Findings {
			for _, sp := range SplitSegments(raw[finding.ByteStart:finding.ByteEnd], defaultTargetSegmentBytes) {
				inspect(finding.ByteStart+sp.Start, finding.ByteStart+sp.End, finding.InCodeFence || sp.StartsFence)
			}
		}
	}
	return report
}

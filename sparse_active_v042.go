//go:build minirehs_regions

package secvec

import (
	"math"
	"unsafe"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

func unsafeStrBytes(s string) []byte {
	if len(s) == 0 {
		return nil
	}
	return unsafe.Slice(unsafe.StringData(s), len(s))
}

func (m *HTTPRegionRanker) compileZeroSignalFastTables() {
	m.zeroSignalFast = false
	m.safeBandMask = 0
	if len(m.trees) == 0 {
		m.zeroSignalFast = true
		m.emptyScore = 0
		m.maxDecimalScore = 0
		return
	}
	if len(m.bands) == 0 {
		return
	}
	for bi := 0; bi < len(m.bands) && bi < 16; bi++ {
		b := &m.bands[bi]
		if b.through < 0 || b.needsSpectrum {
			continue
		}
		badGuard := false
		for _, g := range b.guards {
			switch g.feature {
			case DimShannonEntropy, DimRepeatRunRatio, DimNumericPurity, DimPayloadLenLog:
				if g.upper < 1.0 {
					badGuard = true
				}
			case DimCaseFlipRate, DimTokenSwitchRate:
				// Handled in mayExceedZeroSignalBand0 (conservatively requires !st.HasDecoded when upper < 1.0).
			}
			if badGuard {
				break
			}
		}
		if badGuard {
			continue
		}
		if b.grid != nil {
			exceeds := false
			for _, p := range b.grid.prob {
				if regionPriority(p, 0) >= minHTTPValueRank {
					exceeds = true
					break
				}
			}
			if exceeds {
				continue
			}
		} else if regionPriority(b.probability, 0) >= minHTTPValueRank {
			continue
		}
		m.safeBandMask |= uint16(1) << bi
	}
	if (m.safeBandMask & 1) == 0 {
		return
	}
	var zero PVec2x
	m.emptyScore = m.rank(zero[:88], 0)
	maxSc := m.emptyScore
	for n := 1; n <= maxPendingDecimal; n++ {
		var dec PVec2x
		dec[DimNumericPurity] = 1
		dec[DimPayloadLenLog] = scalarLenLog[n]
		sc := m.rank(dec[:88], 0)
		m.decimalScores[n] = sc
		if sc > maxSc {
			maxSc = sc
		}
	}
	if maxSc < minHTTPValueRank {
		m.maxDecimalScore = maxSc
		m.zeroSignalFast = true
	}
}

// ZeroSignalSkippedFields returns the number of certified zero-signal regions in the
// most recent HTTPRegionWorkspace scan that bypassed 88d PVec2x float projection and
// Top-K ranking via the v0.4.2 Sparse Active-Region fast-skip.
func (w *HTTPRegionWorkspace) ZeroSignalSkippedFields() int {
	if w == nil {
		return 0
	}
	return w.zeroSignalSkipped
}

// ZeroSignalSkippedBytes returns the raw byte volume of certified zero-signal regions
// skipped without 88d PVec2x float projection in the most recent scan.
func (w *HTTPRegionWorkspace) ZeroSignalSkippedBytes() int {
	if w == nil {
		return 0
	}
	return w.zeroSignalBytes
}

func (w *HTTPRegionWorkspace) computeSparseActiveEligible(cfg HTTPRegionConfig, global bool) bool {
	if !global || (!w.context.screen && !cfg.SparseActive) || cfg.DisableSparseActive ||
		cfg.Selection == (ragel.RegionSelection{}) ||
		cfg.Selection.ExpandAt < minHTTPValueRank || cfg.Selection.ExpandAt > 1 ||
		cfg.Selection.MinK > 2 ||
		(cfg.Selection.MinK > 0 && cfg.Selection.MinK == cfg.Selection.MaxK) ||
		cfg.Model != nil || cfg.Ranker == nil || !cfg.Ranker.zeroSignalFast {
		return false
	}
	if w.semantic != nil || cfg.Refocus ||
		(w.context.telemetry.active && w.context.builder == nil) || w.context.securityReport.active ||
		(w.values.active && !w.values.filtering) ||
		reuseNeutralValues || reuseHTTPValues {
		return false
	}
	return true
}

func (w *HTTPRegionWorkspace) sparseDropsZeroSignalTopK() bool {
	sel := w.selection
	return w.sparseActive && sel.ExpandAt >= minHTTPValueRank && sel.MinK <= 2 && !(sel.MinK > 0 && sel.MinK == sel.MaxK)
}

func (w *HTTPRegionWorkspace) canSparseSkip() bool {
	return w.sparseActive && w.sparseDropsZeroSignalTopK() &&
		w.context.builder == nil && w.context.route == nil && !w.context.telemetry.active &&
		w.semantic == nil && w.sampling.active == 0 && w.budget.business == nil
}

func isCleanSparseZeroVector(v *PVec2x, part ragel.FlowPart, propRole ragel.Role, truncated, markHit bool) bool {
	if truncated || markHit {
		return false
	}
	if part == plans.FlowHeaderValue && (propRole == plans.HeaderTrust || propRole == plans.HeaderRoute) {
		return false
	}
	if v == nil {
		return true
	}
	return v[DimSymbolDensity] == 0 &&
		v[DimURLEncodeDensity] == 0 &&
		v[DimEscapeDensity] == 0 &&
		v[DimBinaryCtrlRatio] == 0 &&
		v[DimQuoteImbalance] == 0 &&
		v[DimWeirdWhitespace] == 0 &&
		v[DimCommentNullSignal] == 0 &&
		v[DimNestedEncodeDepth] == 0 &&
		v[DimEvasionUnicodeSplit] == 0 &&
		v[DimReconScannerSignal] == 0 &&
		v[DimCrawlerBotSignal] == 0 &&
		v[Dim2xSuppressProse] == 0 &&
		v[Dim2xSuppressSafeURI] == 0 &&
		v[Dim2xSuppressCleanStruct] == 0
}

func zeroSignalLenAndEnt(rawLen int) (lenLog, ent float32) {
	if rawLen <= 0 {
		return 0, 0
	}
	if rawLen < len(scalarLenLog) {
		lenLog = scalarLenLog[rawLen]
	} else {
		lenLog = float32(clamp01(math.Log1p(float64(rawLen)) / math.Log1p(4096)))
	}
	if rawLen > 1 {
		ent = min(float32(0.50), 0.42*lenLog)
	}
	return lenLog, ent
}

func (w *HTTPRegionWorkspace) recordSparseZeroValue(loc ParamLocation, rawLen int, shape uint8, fit float32, _ *PVec2x, win ragel.SyntaxWindow) {
	if w.collectGlobal {
		if w.collectWindows && loc == LocHeader && win.End != 0 {
			for i, x := range windowFeatures(win) {
				w.zeroSigWindow[i] = max(w.zeroSigWindow[i], x)
			}
		}
		if shape > 0 && shape <= 6 {
			sidx := shape - 1
			if fit > w.zeroSigPeaks[sidx] {
				w.zeroSigPeaks[sidx] = fit
			}
			w.zeroSigSums[sidx] += fit
		}
		lenLog, ent := zeroSignalLenAndEnt(rawLen)
		if lenLog > w.zeroSigPeaks[DimPayloadLenLog] {
			w.zeroSigPeaks[DimPayloadLenLog] = lenLog
		}
		if ent > w.zeroSigPeaks[DimShannonEntropy] {
			w.zeroSigPeaks[DimShannonEntropy] = ent
		}
		w.zeroSigSums[6] += lenLog
		w.zeroSigSums[7] += ent
	}
	w.zeroSignalValues++
	w.zeroSignalSkipped++
	w.zeroSignalBytes += rawLen
}

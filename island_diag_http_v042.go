//go:build minirehs_regions

package secvec

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

// islandDiagFieldEntry captures zero-intrusion diagnostic observations for one HTTP field
// ONLY when HTTPRegionWorkspace.islandDiag != nil.
type islandDiagFieldEntry struct {
	observed       bool
	level          IslandLevel
	litMask        LampMask
	legacyLitMask  LampMask
	yieldMask      LampMask
	activeGrammars uint32
	elapsedNs      int64
	hits           []IslandLampHit
	yieldFamily    string
	yieldSpan      [2]int
	recover        bool
	atoms          []IslandAtomSummary
	stackStall     string
}

type islandDiagSlot struct {
	loc    ParamLocation
	name   string
	length int
}

// islandDiagSession is attached to HTTPRegionWorkspace ONLY during DiagnoseHTTPIslands
// or ProfileHTTPIslandCorpus calls. In production w.islandDiag is nil (0 overhead).
type islandDiagSession struct {
	slots         []islandDiagSlot
	values        [][]byte
	wire          []byte // diagnostic-only excerpts at committed source spans
	collectHits   bool
	compareLegacy bool
	fields        []islandDiagFieldEntry

	// Corpus accumulators
	funnel       IslandFunnelStats
	litCounts    [NumIslandLamps]int64
	legacyCounts [NumIslandLamps]int64
	yieldCounts  [NumIslandLamps]int64
	impactCounts [NumIslandLamps]int64
	lampNs       [NumIslandLamps]int64
}

var diagHTTPDetOnce = sync.OnceValues(func() (*HTTPDetector, error) {
	return DefaultHTTPDetector()
})

// DiagnoseHTTPIslands runs a side-by-side Reactive (L0–L4) vs ForceAllLampsLit
// diagnosis on a single raw HTTP/1.x request, returning per-field lamp ignition
// witnesses, L0–L4 tiers, yielded spans, and automatic [FN-L1/L2/L3] or [FP-L1/L3] triage.
func DiagnoseHTTPIslands(rawHTTP []byte, expected string) (IslandSingleDiagReport, error) {
	return DiagnoseHTTPIslandsWithFraming(rawHTTP, expected, HTTPFramingOptions{})
}

// DiagnoseHTTPIslandsWithFraming applies the same input contract to both detector passes.
func DiagnoseHTTPIslandsWithFraming(rawHTTP []byte, expected string, framing HTTPFramingOptions) (IslandSingleDiagReport, error) {
	det, err := diagHTTPDetOnce()
	if err != nil {
		return IslandSingleDiagReport{}, err
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		return IslandSingleDiagReport{}, err
	}

	// Pass 1: Reactive L0–L4 with diagnostic capture
	var wReactive HTTPRegionWorkspace
	defer wReactive.Close()
	wReactive.SetFramingOptions(framing)
	wReactive.execution = []FieldExecution{}
	sessR := &islandDiagSession{collectHits: true}
	wReactive.islandDiag = sessR
	resR, _, verdictR, err := det.ShadowResultInto(rawHTTP, cfg, nil, &wReactive, HTTPInputComplete)
	if err != nil {
		return IslandSingleDiagReport{}, err
	}

	// Pass 2: ForceAllLampsLit Oracle
	var wForced HTTPRegionWorkspace
	defer wForced.Close()
	wForced.SetFramingOptions(framing)
	sessF := &islandDiagSession{collectHits: false}
	wForced.islandDiag = sessF
	wForced.forceAllLamps = true
	_, _, verdictF, err := det.ShadowResultInto(rawHTTP, cfg, nil, &wForced, HTTPInputComplete)
	if err != nil {
		return IslandSingleDiagReport{}, err
	}

	var litUnion, yieldUnion, forcedYieldUnion LampMask
	nFields := max(len(sessR.fields), len(sessF.fields))
	fieldReports := make([]IslandFieldDiag, 0, nFields)
	for i := 0; i < nFields; i++ {
		var field islandDiagSlot
		if i < len(sessR.slots) {
			field = sessR.slots[i]
		}
		var execution *FieldExecution
		if i < len(wReactive.execution) {
			execution = &wReactive.execution[i]
		}
		var er, ef islandDiagFieldEntry
		if i < len(sessR.fields) {
			er = sessR.fields[i]
		}
		if i < len(sessF.fields) {
			ef = sessF.fields[i]
		}
		litUnion |= er.litMask
		yieldUnion |= er.yieldMask
		forcedYieldUnion |= ef.yieldMask
		dark := ef.yieldMask &^ er.litMask

		fr := IslandFieldDiag{
			Index:    i,
			Location: string(field.loc), Name: field.name, RawLen: field.length, Execution: execution,
			ZeroSignalSkip:    execution != nil && execution.ZeroSignal,
			Level:             er.level.String(),
			LevelID:           er.level,
			LitMask:           uint32(er.litMask),
			LitLamps:          er.litMask.Names(),
			YieldMask:         uint32(er.yieldMask),
			YieldLamps:        er.yieldMask.Names(),
			ForcedYield:       uint32(ef.yieldMask),
			ForcedLamps:       ef.yieldMask.Names(),
			DarkLamps:         dark.Names(),
			ActiveGrammars:    er.activeGrammars,
			Hits:              er.hits,
			YieldFamily:       er.yieldFamily,
			ForcedYieldFamily: ef.yieldFamily, ForcedYieldSpan: ef.yieldSpan,
			YieldSpan:  er.yieldSpan,
			Recover:    er.recover,
			Atoms:      ef.atoms,
			StackStall: ef.stackStall,
		}
		fieldReports = append(fieldReports, fr)
	}

	var actDims, supDims []IslandDimScore
	for _, reg := range resR.Regions.Fields {
		var pv PVec2x
		copy(pv[:88], reg.Vector[:88])
		a, s := summarizeDiagVector(&pv)
		actDims = append(actDims, a...)
		supDims = append(supDims, s...)
	}

	darkUnion := forcedDifferences(sessR.fields, sessF.fields)
	rep := IslandSingleDiagReport{
		Surface:                "http",
		Mode:                   "http_detector",
		Expected:               expected,
		ReactiveAlert:          verdictR.Alert,
		ReactiveReview:         verdictR.Review,
		ReactiveFamily:         verdictR.Family,
		ReactiveSource:         verdictR.Attribution,
		ReactiveRisk:           float32(verdictR.RiskScore),
		ForcedVerdictAvailable: true, ForcedAlert: verdictF.Alert,
		ForcedReview:    verdictF.Review,
		ForcedFamily:    verdictF.Family,
		ForcedRisk:      float32(verdictF.RiskScore),
		LitMaskUnion:    uint32(litUnion),
		LitLamps:        litUnion.Names(),
		YieldMaskUnion:  uint32(yieldUnion),
		YieldLamps:      yieldUnion.Names(),
		ForcedYieldMask: uint32(forcedYieldUnion),
		DarkLampMask:    uint32(darkUnion),
		DarkLamps:       darkUnion.Names(),
		ActivatedDims:   actDims,
		SuppressedDims:  supDims,
		Fields:          fieldReports,
	}
	classifySingleDiagVerdict(&rep)
	return rep, nil
}

func readNextCorpusHTTPRequest(br *bufio.Reader, sc *bufio.Scanner, format string, reuse []byte) (raw []byte, label string, eof bool, err error) {
	if format == "framed" || format == "frame" {
		var h [9]byte
		if _, err := io.ReadFull(br, h[:]); err != nil {
			if errors.Is(err, io.EOF) {
				return nil, "", true, nil
			}
			return nil, "", false, err
		}
		if h[4] > 1 {
			return nil, "", false, errors.New("secvec: invalid framed label byte")
		}
		n := int(binary.BigEndian.Uint32(h[5:]))
		if n < 0 || n > 16<<20 {
			return nil, "", false, errors.New("secvec: framed record exceeds 16 MiB limit")
		}
		if cap(reuse) < n {
			reuse = make([]byte, n)
		}
		b := reuse[:n]
		if _, err := io.ReadFull(br, b); err != nil {
			return nil, "", false, err
		}
		lbl := "benign"
		if h[4] == 1 {
			lbl = "attack"
		}
		return b, lbl, false, nil
	}

	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var row struct {
			Request []byte `json:"request"`
			RawReq  string `json:"raw_http"`
			Label   string `json:"label"`
		}
		if err := json.Unmarshal(line, &row); err != nil {
			return nil, "", false, err
		}
		req := row.Request
		if len(req) == 0 {
			req = []byte(row.RawReq)
		}
		return req, row.Label, false, nil
	}
	if err := sc.Err(); err != nil {
		return nil, "", false, err
	}
	return nil, "", true, nil
}

// ProfileHTTPIslandCorpus profiles an entire .frame or .jsonl HTTP dataset, computing
// per-lamp LitCount, YieldCount, DryFireRate, ImpactCount, TotalMs, the L0–L4 funnel,
// optional Before-vs-After legacy islandGate DryFire comparison, and the ForceAllLampsLit
// zero-miss differential oracle (DarkLampBugs == 0).
func ProfileHTTPIslandCorpus(r io.Reader, format string, verifyOracle bool, compareLegacy bool) (IslandCorpusProfileReport, error) {
	return ProfileHTTPIslandCorpusWithFraming(r, format, verifyOracle, compareLegacy, HTTPFramingOptions{})
}

// ProfileHTTPIslandCorpusWithFraming applies the same input contract to both detector passes.
func ProfileHTTPIslandCorpusWithFraming(r io.Reader, format string, verifyOracle bool, compareLegacy bool, framing HTTPFramingOptions) (IslandCorpusProfileReport, error) {
	det, err := diagHTTPDetOnce()
	if err != nil {
		return IslandCorpusProfileReport{}, err
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		return IslandCorpusProfileReport{}, err
	}

	var wReactive, wForced HTTPRegionWorkspace
	defer wReactive.Close()
	wReactive.SetFramingOptions(framing)
	defer wForced.Close()
	wForced.SetFramingOptions(framing)
	sessR := &islandDiagSession{compareLegacy: compareLegacy}
	wReactive.islandDiag = sessR

	var sessF *islandDiagSession
	if verifyOracle {
		sessF = &islandDiagSession{}
		wForced.islandDiag = sessF
		wForced.forceAllLamps = true
	}

	t0 := time.Now()
	var br *bufio.Reader
	var sc *bufio.Scanner
	if format == "framed" || format == "frame" {
		br = bufio.NewReaderSize(r, 256<<10)
	} else {
		sc = bufio.NewScanner(r)
		sc.Buffer(make([]byte, 256<<10), 16<<20)
	}

	var reuse []byte
	var diffs []IslandOracleDiff
	darkBugs := 0
	alertDrifts := 0
	reqIdx := 0

	for {
		raw, lbl, eof, rerr := readNextCorpusHTTPRequest(br, sc, format, reuse)
		if rerr != nil {
			return IslandCorpusProfileReport{}, fmt.Errorf("request %d: %w", reqIdx, rerr)
		}
		if eof {
			break
		}
		reuse = raw[:0]
		reqIdx++

		resR, _, verdictR, derr := det.ShadowResultInto(raw, cfg, nil, &wReactive, HTTPInputComplete)
		if derr != nil {
			return IslandCorpusProfileReport{}, fmt.Errorf("request %d reactive: %w", reqIdx, derr)
		}
		sessR.funnel.TotalRequests++
		inFields := int64(resR.Regions.Stats.InputFields)
		sessR.funnel.TotalFields += inFields
		sessR.funnel.ZeroSignalSkipped += int64(wReactive.ZeroSignalSkippedFields())

		observedQB := int64(0)

		for idx := range sessR.fields {
			fe := &sessR.fields[idx]
			if !fe.observed {
				continue
			}
			observedQB++

			switch fe.level {
			case IslandLevelL0Silent:
				sessR.funnel.L0SilentCount++
			case IslandLevelL1Filtered:
				sessR.funnel.L1FilteredCount++
			case IslandLevelL2MicroScan:
				sessR.funnel.L2MicroScanCount++
			case IslandLevelL3Workspace:
				sessR.funnel.L3WorkspaceCount++
			case IslandLevelL4ColdPath:
				sessR.funnel.L4ColdPathCount++
			}
			for id := LampID(0); id < NumIslandLamps; id++ {
				if fe.litMask.Has(id) {
					sessR.litCounts[id]++
					sessR.lampNs[id] += fe.elapsedNs
				}
				if compareLegacy && fe.legacyLitMask.Has(id) {
					sessR.legacyCounts[id]++
				}
				if fe.yieldMask.Has(id) {
					sessR.yieldCounts[id]++
					if verdictR.Alert && resR.Attribution.Source == HTTPAlertMorpheme && resR.Attribution.Index == idx {
						sessR.impactCounts[id]++
					}
				}
			}
		}
		sessR.funnel.EligibleQueryBody += observedQB
		if rem := inFields - int64(wReactive.ZeroSignalSkippedFields()) - observedQB; rem > 0 {
			sessR.funnel.IneligibleFields += rem
		}

		if verifyOracle {
			_, _, verdictF, ferr := det.ShadowResultInto(raw, cfg, nil, &wForced, HTTPInputComplete)
			if ferr != nil {
				return IslandCorpusProfileReport{}, fmt.Errorf("request %d oracle: %w", reqIdx, ferr)
			}
			dark := forcedDifferences(sessR.fields, sessF.fields)
			missedAttackAlert := verdictF.Alert && !verdictR.Alert
			if verdictF.Alert != verdictR.Alert {
				alertDrifts++
			}
			if missedAttackAlert || (dark != 0 && lbl == "attack" && !verdictR.Alert) {
				darkBugs++
				if len(diffs) < 32 {
					diffs = append(diffs, IslandOracleDiff{
						RequestIndex:   reqIdx,
						Label:          lbl,
						ReactiveAlert:  verdictR.Alert,
						ForcedAlert:    verdictF.Alert,
						ReactiveFamily: verdictR.Family,
						ForcedFamily:   verdictF.Family,
						DarkLamps:      dark.Names(),
					})
				}
			}
		}
	}

	bypassed := sessR.funnel.L0SilentCount + sessR.funnel.L1FilteredCount + sessR.funnel.L2MicroScanCount
	if sessR.funnel.EligibleQueryBody > 0 {
		sessR.funnel.WorkspaceBypassPct = 100.0 * float64(bypassed) / float64(sessR.funnel.EligibleQueryBody)
	}

	lampStats := make([]IslandLampStats, NumIslandLamps)
	for id := LampID(0); id < NumIslandLamps; id++ {
		litC := sessR.litCounts[id]
		yldC := sessR.yieldCounts[id]
		legC := sessR.legacyCounts[id]
		dry := 0.0
		if litC > 0 {
			dry = max(0, 1.0-float64(yldC)/float64(litC))
		}
		legDry := 0.0
		if legC > 0 {
			legDry = max(0, 1.0-float64(yldC)/float64(legC))
		}
		redPct := 0.0
		if legC > 0 && legC >= litC {
			redPct = 100.0 * float64(legC-litC) / float64(legC)
		}
		lampStats[id] = IslandLampStats{
			LampID:            id,
			Lamp:              id.String(),
			Group:             id.Group(),
			LitCount:          litC,
			YieldCount:        yldC,
			DryFireRate:       dry,
			ImpactCount:       sessR.impactCounts[id],
			TotalMs:           float64(sessR.lampNs[id]) / 1e6,
			LegacyLitCount:    legC,
			LegacyDryFireRate: legDry,
			LitReductionPct:   redPct,
		}
	}

	return IslandCorpusProfileReport{
		Format:            format,
		CompareLegacy:     compareLegacy,
		OracleVerified:    verifyOracle,
		DarkLampBugs:      darkBugs,
		AlertDriftCount:   alertDrifts,
		ElapsedMs:         float64(time.Since(t0).Microseconds()) / 1000.0,
		Funnel:            sessR.funnel,
		Lamps:             lampStats,
		OracleDiffSamples: diffs,
	}, nil
}

package triage

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/secvec"
)

// ParseAblationTier parses human strings ("B0".."B6") into secvec.AblationTier.
func ParseAblationTier(s string) (secvec.AblationTier, error) {
	u := strings.ToUpper(strings.TrimSpace(s))
	switch {
	case u == "B0" || strings.HasPrefix(u, "B0_"):
		return secvec.AblationB0Baseline, nil
	case u == "B1" || strings.HasPrefix(u, "B1_"):
		return secvec.AblationB1LexicalAtoms, nil
	case u == "B2" || strings.HasPrefix(u, "B2_"):
		return secvec.AblationB2BoundaryEvidence, nil
	case u == "B3" || strings.HasPrefix(u, "B3_"):
		return secvec.AblationB3CompositeAtoms, nil
	case u == "B4" || strings.HasPrefix(u, "B4_"):
		return secvec.AblationB4PartialASTRelation, nil
	case u == "B5" || strings.HasPrefix(u, "B5_"):
		return secvec.AblationB5SemanticVector, nil
	case u == "B6" || strings.HasPrefix(u, "B6_"):
		return secvec.AblationB6LearnedModel, nil
	default:
		return secvec.AblationB0Baseline, fmt.Errorf("unknown ablation tier %q (expected B0..B6)", s)
	}
}

// CaptureSnapshot replays a batch of CaseInputs under the specified AblationTier and records
// deterministic per-sample decisions for historical regression gating (Direction 6).
func (e *Engine) CaptureSnapshot(cases []CaseInput, tier secvec.AblationTier, label string) SnapshotFile {
	ws := morpheme.NewWorkspace()
	recs := make([]SnapshotRecord, 0, len(cases))
	for i, c := range cases {
		id := c.ID
		if id == "" {
			id = fmt.Sprintf("case-%04d", i+1)
		}
		_, normMode := parseInputMode(c.Mode)
		expNorm, _ := resolveExpectedOutcome(c.Expected, false)
		out, err := e.evaluateSingleTier(normMode, []byte(c.Input), tier, ws)
		if err != nil {
			recs = append(recs, SnapshotRecord{ID: id, Mode: normMode, EvaluationError: err.Error()})
			continue
		}
		recs = append(recs, SnapshotRecord{
			ID: id, InputDigest: fmt.Sprintf("%x", sha256.Sum256([]byte(c.Input))),
			Mode:              normMode,
			Expected:          expNorm,
			Alert:             out.DetectorAlert,
			Review:            out.Review,
			Incomplete:        out.Incomplete,
			SimulatedWAFBlock: out.SimulatedWAFBlock,
			Family:            out.Family,
			Basis:             out.Basis,
			RiskScore:         round4(out.RiskScore),
		})
	}
	if label == "" {
		label = tier.String()
	}
	return SnapshotFile{
		Label:       label,
		Tier:        tier.String(),
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Records:     recs,
	}
}

// SaveSnapshotFile writes a SnapshotFile as indented JSON.
func SaveSnapshotFile(path string, snap SnapshotFile) error {
	b, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

// LoadSnapshotFile loads a previously saved SnapshotFile.
func LoadSnapshotFile(path string) (SnapshotFile, error) {
	var snap SnapshotFile
	b, err := os.ReadFile(path)
	if err != nil {
		return snap, err
	}
	if err := json.Unmarshal(b, &snap); err != nil {
		return snap, err
	}
	return snap, nil
}

// CompareTiers runs incremental replay comparing baseTier vs candTier across cases.
func (e *Engine) CompareTiers(cases []CaseInput, baseTier, candTier secvec.AblationTier) ReplayDiffReport {
	baseSnap := e.CaptureSnapshot(cases, baseTier, baseTier.String())
	candSnap := e.CaptureSnapshot(cases, candTier, candTier.String())
	return DiffSnapshots(baseSnap, candSnap)
}

// DiffSnapshots performs per-sample regression & gain auditing between a baseline snapshot
// and a candidate snapshot, highlighting FixedFN, EliminatedFP, RegressedLostHits, RegressedNewFP,
// and FamilyDrifts.
func DiffSnapshots(base, cand SnapshotFile) ReplayDiffReport {
	rep := ReplayDiffReport{
		BaselineLabel:  nonEmpty(base.Label, base.Tier),
		CandidateLabel: nonEmpty(cand.Label, cand.Tier),
	}
	invalid := func(reason string) ReplayDiffReport {
		return ReplayDiffReport{BaselineLabel: rep.BaselineLabel, CandidateLabel: rep.CandidateLabel, InvalidComparison: reason, HasBlockingRegression: true}
	}
	if len(base.Records) == 0 || len(base.Records) != len(cand.Records) {
		return invalid("empty or different sample counts")
	}
	baseByID := make(map[string]SnapshotRecord, len(base.Records))
	for _, r := range base.Records {
		if _, dup := baseByID[r.ID]; dup || r.ID == "" || r.EvaluationError != "" {
			return invalid("invalid baseline record: " + r.ID)
		}
		baseByID[r.ID] = r
	}
	for _, cr := range cand.Records {
		br, ok := baseByID[cr.ID]
		if !ok || cr.EvaluationError != "" || br.InputDigest == "" || br.InputDigest != cr.InputDigest || br.Mode != cr.Mode || br.Expected != cr.Expected {
			return invalid("missing, duplicate, failed or mismatched sample: " + cr.ID)
		}
		delete(baseByID, cr.ID)
		rep.ComparedCases++
		exp := nonEmpty(cr.Expected, br.Expected)

		if br.Alert != cr.Alert {
			var changeType string
			switch {
			case !br.Alert && cr.Alert && exp == "attack":
				changeType = "FIXED_FN"
				rep.FixedFN++
			case !br.Alert && cr.Alert && exp == "benign":
				changeType = "REGRESSED_NEW_FP"
				rep.RegressedNewFP++
			case br.Alert && !cr.Alert && exp == "benign":
				changeType = "ELIMINATED_FP"
				rep.EliminatedFP++
			case br.Alert && !cr.Alert && exp == "attack":
				changeType = "REGRESSED_LOST_HIT"
				rep.RegressedLostHits++
			default:
				changeType = "ALERT_FLIP"
			}
			rep.Changes = append(rep.Changes, SampleRegressionDiff{
				ID:         cr.ID,
				ChangeType: changeType,
				Expected:   exp,
				BaseAlert:  br.Alert,
				CandAlert:  cr.Alert,
				BaseFamily: br.Family,
				CandFamily: cr.Family,
				BaseRisk:   br.RiskScore,
				CandRisk:   cr.RiskScore,
				CandBasis:  cr.Basis,
			})
			continue
		}

		// Both alerted: check CWE/family attribution drift!
		if br.Alert && cr.Alert && br.Family != "" && cr.Family != "" && br.Family != cr.Family {
			rep.FamilyDrifts++
			rep.Changes = append(rep.Changes, SampleRegressionDiff{
				ID:         cr.ID,
				ChangeType: "FAMILY_DRIFT",
				Expected:   exp,
				BaseAlert:  br.Alert,
				CandAlert:  cr.Alert,
				BaseFamily: br.Family,
				CandFamily: cr.Family,
				BaseRisk:   br.RiskScore,
				CandRisk:   cr.RiskScore,
				CandBasis:  cr.Basis,
			})
		}
	}

	rep.HasBlockingRegression = rep.RegressedLostHits > 0 || rep.RegressedNewFP > 0 || rep.FamilyDrifts > 0
	return rep
}

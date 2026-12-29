package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/projector"
	"github.com/yaklang/secvec/vecplan"
)

// A classifier can react to the *spelling* of an encoded word even
// without a lexical match. Require an exact accounting of the bytes on
// both tracks and no evidence of a partial or complete operation. Only
// whole segments are eligible. Do not reinterpret natural language intent.
func (s *payloadStream) encodedWord(family string) bool {
	acts, f := s.actions.Results(), &s.engine.flags
	st := &s.ws.sc.Stats
	if family == ClassPromptInjection || s.sum.hardExploit || s.sum.inCodeFence ||
		st.BytesTotal != len(s.raw) || st.BytesTotal > summaryDecodeBytes ||
		!st.ValidUTF8 || st.HasFences || st.Ctrls != 0 || st.NullBytes != 0 || st.B64Len != 0 ||
		st.BidiMarkHits != 0 || st.LatinFoldHits != 0 || st.HTMLEntCount != 0 ||
		st.HexUniEsc != 0 || st.EvasionUnicodeHits != 0 || st.CommentHits != 0 ||
		acts.ActiveChains(ragel.TrackRaw)|acts.ActiveChains(ragel.TrackDecoded) != 0 ||
		acts.AnyFlag(f.commandAction) || acts.AnyFlag(f.promptImperativeTok) ||
		acts.AnyFlag(f.hardSQLCore) || acts.AnyFlag(f.hardSQLConfirm) ||
		acts.AnyFlag(f.hardCmdUnix) || acts.AnyFlag(f.hardCmdWin) || acts.AnyFlag(f.hardUnixShellTok) || acts.AnyFlag(f.hardXSS) {
		return false
	}
	if !st.HasDecoded {
		return family == ClassOpenRedirect && st.BytesTotal >= 12 && st.BytesTotal == 6*int(st.Freq['\\']) &&
			acts.Flag(ragel.TrackRaw, f.escapedWord)
	}
	// The only admissible punctuation is the entire opening sequence
	// of an ATX heading, followed by whitespace and a plain title.
	if st.NormSymbols != 0 {
		edges, ok := vecplan.CaptureHeading(s.actions.Literals(ragel.TrackDecoded))
		if !ok || !encodedHeading(edges, st) {
			return false
		}
	} else if st.NormHighBytes == 0 {
		return false
	}
	// Each percent triple consumes two extra bytes per layer. Account
	// for every contraction to exclude encoded ASCII commands, mixed
	// depths and residual escapes.
	escapes, plus := int(st.Freq['%']), int(st.Freq['+'])
	return st.NormValidUTF8 && st.NestedLayers >= 1 && st.NestedLayers <= 2 &&
		st.NormLetterBytes == st.NormHighBytes &&
		escapes > 0 && st.URLEncBytes == 3*escapes && (plus == 0 || st.QueryPlusDecoded) &&
		st.BytesTotal-st.NormLen == 2*st.NestedLayers*escapes &&
		escapes+plus == st.NormHighBytes+st.NormBlanks+st.NormSymbols &&
		st.Alphas+st.Digits+escapes+plus == st.BytesTotal &&
		st.NormAlphas+st.NormDigits+st.NormHighBytes+st.NormBlanks+st.NormSymbols == st.NormLen
}

func encodedHeading(edges vecplan.HeadingEdges, st *ragel.StreamStats) bool {
	n := st.NormSymbols
	return n >= 1 && n <= 6 && n+3 <= st.NormLen && st.NormAlphas+st.NormLetterBytes >= 2 &&
		edges.Levels == 1<<(n-1) && !edges.ExtraSeparator && !edges.TrailingSeparator
}

// Only the final decision may use a placement proof. Preserve the original
// lexical evidence, category counts, vector and classifier prediction.
type labelPlacement = projector.LabelPlacement

const (
	noPlacement = projector.NoPlacement
	wordList    = projector.WordList
	tagList     = projector.TagList
	caption     = projector.Caption
)

const (
	operandHints uint64 = 1<<(DimPrimCmdShellMeta-24) | 1<<(DimPrimCmdBinOS-24) | 1<<(Dim2xSubCMDiUnix-24)
	timerHints   uint64 = 1<<(DimPrimSQLFunc-24) | 1<<(Dim2xSubSQLiTimeError-24)
)

// A label needs a single complete match and compatible raw and decoded
// spans. The source bytes have already been consumed on the selected lane.
func operandPosition(f *payloadFlagIDs, ids *payloadChainIDs, s *ragel.StreamStats, acts ragel.ActionFacts, coords ragel.DecodedCoordinates, width int, active uint64) labelPlacement {
	if active != operandHints && active != operandHints|timerHints {
		return noPlacement
	}
	if s == nil || s.BytesTotal != width || !s.ValidUTF8 || s.HasFences || s.Ctrls != 0 || s.NullBytes != 0 ||
		s.B64Len != 0 || s.NestedLayers > 1 || s.CommentHits != 0 || s.HexUniEsc != 0 ||
		s.HTMLEntCount != 0 || s.EvasionUnicodeHits != 0 ||
		acts.AnyFlag(f.hardCmdUnix) || acts.AnyFlag(f.hardCmdWin) || acts.AnyFlag(f.hardUnixShellTok) ||
		acts.AnyFlag(f.pipeCommand) || acts.AnyFlag(f.shellDelay) || acts.AnyFlag(f.trailingBareShellCmd) ||
		acts.AnyFlag(f.hardSQLCore) || acts.AnyFlag(f.hardSQLConfirm) || acts.AnyFlag(f.hardXSS) ||
		acts.AnyFlag(f.highRiskFile) || acts.AnyFlag(f.maskedSystemPath) || acts.AnyFlag(f.tmplDelims) ||
		acts.AnyFlag(f.oastCanaryHost) || acts.AnyFlag(f.computedOutput) || acts.AnyFlag(f.highRiskSSRF) ||
		acts.AnyFlag(f.commandAction) {
		return noPlacement
	}
	tr := ragel.TrackRaw
	mask := s.RawByteMask
	if s.HasDecoded {
		if !s.NormValidUTF8 || s.NormLen == 0 || s.URLEncBytes != int(s.Freq['%'])*3 {
			return noPlacement
		}
		tr = ragel.TrackDecoded
		mask = s.NormByteMask
	}
	if mask[0]&0xffffffff != 0 || mask[1]>>63 != 0 {
		return noPlacement
	}
	timer := active&timerHints != 0
	if timer && (!acts.Flag(tr, f.sqlBoolOrSelectSpace) || acts.AnyFlag(f.doubleDash)) {
		return noPlacement
	}
	allowed := uint64(1) << ids.cmdShellExec
	if timer {
		allowed |= 1 << ids.sqlTimeBlind
	}
	a, z, ok := operandSpan(acts, ids, tr, allowed)
	if !ok {
		return noPlacement
	}
	v, ok := vecplan.CaptureOperand(acts, tr, ids.cmdShellExec, s, coords)
	if !ok || z > v.Width || a < 3 || z <= a+4 {
		return noPlacement
	}
	if tr == ragel.TrackDecoded {
		if s.QueryPlusDecoded && (acts.ActiveChains(ragel.TrackRaw) != 0 || !v.Object || s.BytesTotal-s.NormLen != 2*(s.URLEncBytes/3) || s.NormSpaces < int(s.Freq['+'])) {
			return noPlacement
		}
		if acts.ActiveChains(ragel.TrackRaw) != 0 {
			left, right := coords.Original(a, z)
			i, j, ok := operandSpan(acts, ids, ragel.TrackRaw, allowed)
			if !ok || i != left || j != right || j > s.BytesTotal {
				return noPlacement
			}
		}
	}
	return projector.OperandPosition(v, timer)
}

func operandSpan(acts ragel.ActionFacts, ids *payloadChainIDs, tr ragel.TrackKind, allowed uint64) (int, int, bool) {
	id := ids.cmdShellExec
	hit := acts.Chain(tr, id)
	if acts.ActiveChains(tr)&^allowed != 0 || hit.Hits != 1 || hit.Unfenced != 1 || acts.Chain(tr, ids.sqlTimeBlind).Hits != 0 {
		return 0, 0, false
	}
	p, ok := acts.ChainPositions(tr)
	a, z := acts.UnfencedSpan(tr, id)
	return int(a), int(z), ok && !p.Incomplete && p.Count == 1 && p.FirstFrom == a && p.FirstTo == z
}

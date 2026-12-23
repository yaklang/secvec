package secvec

import "github.com/yaklang/secvec/morpheme"

// memberLabels is a positive proof of a closed tree of display labels.
// It never decodes bytes. It applies the existing JSON transition table
// to the complete, field-local token stream. In particular it cannot
// convert a reserved name with a container value into a scalar label.
func memberLabels(w *morpheme.Workspace) bool {
	atoms, bounds, words, ok := w.CompleteSymbolicField()
	if !ok || len(atoms) < 5 || atoms[0].Roles&morpheme.RoleBraceOpen == 0 {
		return false
	}
	var g jsonGrammar
	var open [morpheme.MaxExprStackDepth]byte
	var keys [morpheme.MaxRetainedAtoms / 2]struct{ scope, index int }
	var scope [morpheme.MaxExprStackDepth]int
	var seen uint8
	var pending bool
	depth, next, count := 0, 0, 0
	for i, a := range atoms {
		const damaged = morpheme.BoundCommentCandidate | morpheme.BoundDocRegion | morpheme.BoundControlChar | morpheme.BoundTruncation | morpheme.BoundUnparseable | morpheme.BoundHTTPField | morpheme.BoundUnicodeSeparator
		if a.FieldID != 0 || a.Flags&morpheme.AtomFlagComplete == 0 || bounds[i].KindMask&damaged != 0 || a.Transform&^(morpheme.TransformURLPercent|morpheme.TransformFormPlus|morpheme.TransformJSONEscape) != 0 {
			return false
		}
		if a.Kind != morpheme.AtomStringLiteralCandidate && a.ViewEnd-a.ViewStart != 1 {
			return false
		}
		switch a.Kind {
		case morpheme.AtomBracketOpen:
			if depth == len(open) || pending {
				return false
			}
			switch {
			case a.Roles&morpheme.RoleBraceOpen != 0:
				open[depth] = '{'
			case a.Roles&morpheme.RoleSquareOpen != 0:
				open[depth] = '['
			default:
				return false
			}
			g.value(open[depth])
			scope[depth] = i
			depth++
		case morpheme.AtomBracketClose:
			if depth == 0 || pending {
				return false
			}
			depth--
			switch {
			case a.Roles&morpheme.RoleBraceClose != 0 && open[depth] == '{':
				g.close('}')
			case a.Roles&morpheme.RoleSquareClose != 0 && open[depth] == '[':
				g.close(']')
			default:
				return false
			}
			if depth == 0 && i+1 != len(atoms) {
				return false
			}
		case morpheme.AtomComma:
			if depth == 0 || pending {
				return false
			}
			g.comma(depth, open[depth-1] == '[')
		case morpheme.AtomColon:
			g.colon()
		case morpheme.AtomStringLiteralCandidate:
			if depth == 0 || next >= len(words) || a.Roles&morpheme.RoleQuoteDouble == 0 {
				return false
			}
			word := &words[next]
			next++
			if word.RawStart != a.RawStart || word.RawEnd != a.RawEnd || word.Is("__proto__") {
				return false
			}
			if g.state.WantsKey() {
				if !word.IsName() || pending || count == len(keys) {
					return false
				}
				for _, k := range keys[:count] {
					if k.scope == scope[depth-1] && word.SameName(&words[k.index]) {
						return false
					}
				}
				keys[count].scope, keys[count].index = scope[depth-1], next-1
				count++
				var bit uint8
				if word.Is("prototype") {
					bit = 1
				} else if word.Is("constructor") {
					bit = 2
				}
				if seen&bit != 0 {
					return false
				}
				pending = bit != 0
				seen |= bit
				g.key()
			} else {
				if !word.IsName() && (!word.Phrase || pending) {
					return false
				}
				g.value('v')
				pending = false
			}
		default:
			return false
		}
		if g.bad {
			return false
		}
	}
	return depth == 0 && seen&1 != 0 && !pending && next == len(words) && g.state.AfterValue()
}

func labelRecordVote(w *morpheme.Workspace) bool {
	v := w.ProjectContentVector()
	x := islandFeatures(w, &v)
	if x[attributeDims] == 0 {
		return false
	}
	label, p := inferIsland(&x, &relationIslandWeights)
	return label == "benign" && p > .5
}

// The record proof is local to a single lexical anomaly. Never use
// metadata to silence a second primitive or an independent behavior.
func loneMemberSignal(v *PVec2x) bool {
	if v[Dim2xFormatProtoAnomaly] <= 0 || v[DimReconScannerSignal] > 0 || v[DimEvasionUnicodeSplit] > 0 {
		return false
	}
	for _, p := range v[DimPrimSQLDML : DimPrimPromptInj+1] {
		if p > 0 {
			return false
		}
	}
	for _, p := range v[Dim2xShortProbeRisk : Dim2xSubURLAuthorityRisk+1] {
		if p > 0 {
			return false
		}
	}
	for _, p := range v[Dim2xSubSQLiUnionStack:Dim2xFormatProtoAnomaly] {
		if p > 0 {
			return false
		}
	}
	return true
}

package secvec

import (
	"net/netip"

	"github.com/yaklang/minirehs/morpheme"
)

// memberLabels is a positive proof of a closed tree of display labels.
// It never decodes bytes. It applies the existing JSON transition table
// to the complete, field-local token stream. In particular it cannot
// convert a reserved name with a container value into a scalar label.
func memberLabels(w *morpheme.Workspace) bool {
	return verifyRecord(w, nil)
}

// Both interpretations share one strict structural walk. Even a scalar
// outside the claimed subtree must have a known, non-executable role.
func verifyRecord(w *morpheme.Workspace, settings *recordSettings) bool {
	atoms, bounds, words, ok := w.CompleteSymbolicField()
	return ok && verifyRecordAtoms(w, atoms, bounds, words, settings, false)
}

// A nested body borrows the same grammar and exact scoped key checks.
// Its scalar grammar is restricted to literal text and unsigned decimals.
func verifyRecordAtoms(w *morpheme.Workspace, atoms []morpheme.Atom, bounds []morpheme.BoundaryEvidence, words []morpheme.SymbolicString, settings *recordSettings, body bool) bool {
	return walkRecord(w, atoms, bounds, words, settings, body, nil)
}

// The same transition table validates a complete object for both
// positive label proofs and competing assignments. No partial match
// is published if a later scalar or delimiter invalidates the record.
func walkRecord(w *morpheme.Workspace, atoms []morpheme.Atom, bounds []morpheme.BoundaryEvidence, words []morpheme.SymbolicString, settings *recordSettings, body bool, writes *recordWrites) bool {
	if len(atoms) < 5 || len(bounds) != len(atoms) || atoms[0].Roles&morpheme.RoleBraceOpen == 0 {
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
			primitive := a.IsIdentifierLike() || a.Kind == morpheme.AtomInteger || writes != nil && a.Roles&morpheme.RoleNumericValue != 0
			if !primitive || settings == nil && !body && writes == nil {
				return false
			}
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
			if settings != nil && (open[depth] != '{' || !settings.open(depth)) {
				return false
			}
			if writes != nil {
				writes.message.open(depth, open[depth])
				writes.key = nil // a container cannot bind a scalar
			}
			g.value(open[depth])
			scope[depth] = i
			depth++
		case morpheme.AtomBracketClose:
			if depth == 0 || pending {
				return false
			}
			if writes != nil {
				writes.message.close(depth)
			}
			depth--
			if settings != nil && !settings.close(depth) {
				return false
			}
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
			if word.RawStart != a.RawStart || word.RawEnd != a.RawEnd || writes == nil && word.Is("__proto__") {
				return false
			}
			if writes != nil {
				if word.OpaqueEscape || a.Flags&morpheme.AtomFlagEmbeddedControl != 0 || a.Transform&morpheme.TransformControl != 0 {
					return false
				}
				if g.state.WantsKey() {
					writes.key = word
					writes.escaped = a.Flags&morpheme.AtomFlagContainsEscape != 0
					name, n := word.ScalarBytes()
					if writes.escaped {
						writes.message.invalid = true
					}
					writes.message.name(depth, name[:n])
					g.key()
				} else {
					value, n := word.ScalarBytes()
					writes.bind(scope[depth-1], a, value[:n])
					if a.Flags&morpheme.AtomFlagContainsEscape != 0 {
						n = 0
					}
					writes.message.scalar(depth, descriptorValue{text: value[:n], quoted: true}, i+1)
					g.value('v')
				}
			} else if g.state.WantsKey() {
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
				if (body || settings != nil) && bit != 0 {
					return false
				}
				if settings != nil {
					settings.stack[depth-1].key = word
				}
				if seen&bit != 0 {
					return false
				}
				pending = bit != 0
				seen |= bit
				g.key()
			} else {
				if settings != nil {
					if !settings.stack[depth-1].scalar(w, a, word) {
						return false
					}
				} else if !word.IsName() && (!word.Phrase || pending) {
					return false
				}
				g.value('v')
				pending = false
			}
		default:
			if writes != nil {
				if depth == 0 || !writes.primitive(w, scope[depth-1], a, depth, i+1) {
					return false
				}
			} else if body {
				if depth == 0 || !recordDecimal(a) {
					return false
				}
			} else if settings == nil || depth == 0 || !settings.stack[depth-1].scalar(w, a, nil) {
				return false
			}
			g.value('v')
		}
		if g.bad {
			return false
		}
	}
	return depth == 0 && (writes != nil || body || settings != nil || seen&1 != 0) && !pending && next == len(words) && g.state.AfterValue()
}

// recordWrites only consumes the exact field's retained typed terms.
// A null or unverifiable name contributes no identity. A complete
// quoted value may retain a type even when its spelling is unknown.
// The reported span belongs to the replacement value, including its
// delimiters for a quoted value in the enclosing field.
type recordWrites struct {
	table    morpheme.MemberTable
	message  messageDescriptor
	key      *morpheme.SymbolicString
	escaped  bool
	conflict islandDecision
}

func (r *recordWrites) bind(scope int, a morpheme.Atom, value []byte) {
	key := r.key
	r.key = nil
	if key == nil || r.conflict.recover && !r.conflict.visual {
		return
	}
	name, n := key.ScalarBytes()
	form, m := key.MixedSpelling()
	if !r.escaped {
		m = 0
	}
	decoded := r.escaped || a.Flags&morpheme.AtomFlagContainsEscape != 0 || a.View != morpheme.ViewRaw
	var match morpheme.MemberComparison
	if len(value) != 0 {
		match = r.table.Compare(scope, name[:n], form[:m], a.Kind, value, decoded)
	} else if a.Kind == morpheme.AtomStringLiteralCandidate && a.ViewEnd-a.ViewStart <= morpheme.MaxVerifySpanBytes+2 {
		match = r.table.CompareType(scope, name[:n], a.Kind, decoded)
	}
	if match.Relation == morpheme.ValRelNotEqual || match.VisualConflict && !r.conflict.recover {
		r.conflict = islandDecision{start: a.RawStart, end: a.RawEnd, decoded: match.Decoded, visual: match.VisualConflict, family: ClassJSONParser, contextual: true, recover: true}
	}
}

func (r *recordWrites) primitive(w *morpheme.Workspace, scope int, a morpheme.Atom, depth, ordinal int) bool {
	switch {
	case a.Roles&morpheme.RoleNumericValue != 0:
		key, n := a.DecimalIdentity()
		if n == 0 {
			return false
		}
		r.message.scalar(depth, descriptorValue{integer: a.Kind == morpheme.AtomInteger || a.Kind == morpheme.AtomSignedNumberCandidate, n: a.IntVal}, ordinal)
		a.Kind = morpheme.AtomInteger // one identity domain for exact decimals
		r.bind(scope, a, key[:n])
		return true
	case w.IdentifierIs(a, "true"):
		a.Kind = morpheme.AtomKeywordCandidate
		r.bind(scope, a, []byte("true"))
	case w.IdentifierIs(a, "false"):
		a.Kind = morpheme.AtomKeywordCandidate
		r.bind(scope, a, []byte("false"))
	case w.IdentifierIs(a, "null"):
		r.key = nil
	default:
		return false
	}
	r.message.scalar(depth, descriptorValue{}, ordinal)
	return true
}

func recordConflict(w *morpheme.Workspace) islandDecision {
	atoms, bounds, words, ok := w.CompleteLiteralField()
	if !ok || len(atoms) < 9 || len(words) < 2 {
		return islandDecision{}
	}
	var writes recordWrites
	if !walkRecord(w, atoms, bounds, words, nil, false, &writes) {
		return islandDecision{}
	}
	if j := writes.message.conflict(); !writes.conflict.recover && j > 0 {
		a := atoms[j-1]
		return islandDecision{family: ClassHTTPSmuggling, start: a.RawStart, end: a.RawEnd, decoded: a.View != morpheme.ViewRaw, contextual: true, recover: true}
	}
	return writes.conflict
}

func labelRecordVote(w *morpheme.Workspace) bool {
	v := w.ProjectContentVector()
	x := islandFeatures(w, &v)
	if x[attributeDims] == 0 {
		return false
	}
	label, p := (*familyTrace)(nil).inferIsland(&x, &relationIslandWeights)
	return label == "benign" && p > .5
}

// A path and a numeric address are meaningful in their own scope. A
// level or port from a sibling object cannot qualify another value.
type recordSettings struct {
	stack         [morpheme.MaxExprStackDepth]settingScope
	log, endpoint bool
}

type settingScope struct {
	key                              *morpheme.SymbolicString
	logging, level, file, host, port bool
}

func (s *recordSettings) open(depth int) bool {
	child := settingScope{}
	if depth != 0 {
		key := s.stack[depth-1].key
		if key == nil || key.Is("host") || key.Is("port") || key.Is("level") || key.Is("file") {
			return false
		}
		child.logging = key.Is("logging") || key.Is("log")
	}
	s.stack[depth] = child
	return true
}

func (s *settingScope) scalar(w *morpheme.Workspace, a morpheme.Atom, value *morpheme.SymbolicString) bool {
	if s.key == nil {
		return false
	}
	switch {
	case s.key.Is("file"):
		s.file = s.logging && value != nil && value.RootedSuffixIs("log")
		return s.file
	case s.key.Is("level"):
		s.level = s.logging && value != nil && value.IsName()
		return s.level
	case s.key.Is("port"):
		s.port = !s.logging && a.Kind == morpheme.AtomInteger && a.Flags&(morpheme.AtomFlagFiniteExact|morpheme.AtomFlagLeadingZero) == morpheme.AtomFlagFiniteExact && a.IntVal > 0 && a.IntVal <= 65535 && a.ViewEnd-a.ViewStart == uint32(a.DigitLen)
		return s.port
	case s.key.Is("host"):
		if s.logging || value == nil {
			return false
		}
		d, ok := value.DottedOctets()
		ip := netip.AddrFrom4(d)
		s.host = ok && (ip.IsPrivate() || ip.IsLoopback())
		return s.host
	default:
		return value != nil && value.IsName() || w.IdentifierIs(a, "true") || w.IdentifierIs(a, "false")
	}
}

func (s *recordSettings) close(depth int) bool {
	v := s.stack[depth]
	if v.file && !v.level || v.host != v.port || depth == 0 && v.host {
		return false
	}
	s.log = s.log || v.file
	s.endpoint = s.endpoint || v.host
	return true
}

func settingsFeatures(w *morpheme.Workspace, mv *morpheme.Semantic128) (x [islandDims]float32) {
	projectCore(x[:], mv)
	if role := textRecordRole(w); role != 0 {
		x[coreSemanticDims+role] = 1
		return x
	}
	var s recordSettings
	if verifyRecord(w, &s) {
		x[coreSemanticDims] = 1
		if s.log {
			x[coreSemanticDims+1] = 1
		}
		if s.endpoint {
			x[coreSemanticDims+2] = 1
		}
	}
	return x
}

// TextRecordRole identifies a complete text envelope in a field.
type TextRecordRole uint8

const (
	TextRecordPart    TextRecordRole = recordTextPart
	TextRecordMessage TextRecordRole = recordTextMessage
)

// RecordProjection is the result of one settings projection. Role is
// zero outside a recognized text envelope. Verified covers the complete
// settings record, while Log and Endpoint specify its supported kind.
type RecordProjection struct {
	Role                               TextRecordRole
	Available, Verified, Log, Endpoint bool
	slot                               int
	vote                               bool
}

// Supports reports a positive settings vote for this exact dimension.
func (r RecordProjection) Supports(slot int) bool { return r.vote && slot == r.slot }

// ProjectRecord reads the existing settings features and performs at most
// one model vote for the unique eligible dimension.
func ProjectRecord(w *morpheme.Workspace) (r RecordProjection) {
	if _, done := w.InputExtent(); !done || w.Status.IsIncomplete() || w.Status&morpheme.StatusInvalidEncoding != 0 {
		return r
	}
	mv := w.ProjectContentVector()
	x := settingsFeatures(w, &mv)
	r.Available = true
	r.Verified = x[coreSemanticDims] != 0
	r.Log, r.Endpoint = x[coreSemanticDims+1] != 0, x[coreSemanticDims+2] != 0
	switch {
	case x[coreSemanticDims+recordTextPart] != 0:
		r.Role = TextRecordPart
	case x[coreSemanticDims+recordTextMessage] != 0:
		r.Role = TextRecordMessage
	}
	switch {
	case r.Role != 0:
		r.slot = Dim2xSubCRLFHeaderSplit
	case r.Log && !r.Endpoint:
		r.slot = DimPrimSensitivePath
	case r.Endpoint && !r.Log:
		r.slot = DimPrimSSRFNetScheme
	default:
		return r
	}
	r.vote = recordFeatureVote(&x, r.slot)
	return r
}

// Share the original admission conditions without reprojecting a field
// for each coordinate inspected by a diagnostic caller.
func settingsVote(w *morpheme.Workspace, slot int) bool {
	mv := w.ProjectContentVector()
	x := settingsFeatures(w, &mv)
	return recordFeatureVote(&x, slot)
}

func recordFeatureVote(x *[islandDims]float32, slot int) bool {
	log, endpoint := x[coreSemanticDims+1] != 0, x[coreSemanticDims+2] != 0
	if slot == Dim2xSubCRLFHeaderSplit {
		if x[coreSemanticDims+recordTextPart] == 0 && x[coreSemanticDims+recordTextMessage] == 0 {
			return false
		}
	} else if log == endpoint || log != (slot == DimPrimSensitivePath) || endpoint != (slot == DimPrimSSRFNetScheme) {
		return false
	}
	return benignSettingsVote(x)
}

// IsolatedRecordSignal checks a record contribution against other
// dimensions in the same field vector. It never changes the vector.
func (v *PVec2x) IsolatedRecordSignal(slot int) bool {
	return v != nil && slot >= 0 && slot < len(v) && loneRecordSignal(v, slot)
}

// SupportedRecordHeader verifies the committed evidence range and role
// of a single header against a complete field-local record.
func (e PayloadMatch) SupportedRecordHeader(w *morpheme.Workspace) bool {
	if _, done := w.InputExtent(); !done || w.Status.IsIncomplete() || w.Status&morpheme.StatusInvalidEncoding != 0 {
		return false
	}
	return recordHeaderVote(w, &e)
}

func benignSettingsVote(x *[islandDims]float32) bool {
	label, p := (*familyTrace)(nil).inferProjected(x, settingsWeights[:])
	return label == "benign" && p > .5
}

// Only the parent and its derived confirmation may be explained. In
// particular an address does not account for traversal or redirect syntax.
func loneRecordSignal(v *PVec2x, slot int) bool {
	if v[slot] == 0 || v[DimReconScannerSignal] != 0 || v[DimEvasionUnicodeSplit] != 0 {
		return false
	}
	for i := DimPrimSQLDML; i <= DimPrimPromptInj; i++ {
		if i != slot && v[i] > 0 {
			return false
		}
	}
	for i := Dim2xSubSQLiUnionStack; i <= Dim2xFormatProtoAnomaly; i++ {
		if i != slot && v[i] > 0 {
			return false
		}
	}
	for i := Dim2xShortProbeRisk; i <= Dim2xSubURLAuthorityRisk; i++ {
		if i == slot || i == Dim2xSubURLAuthorityRisk && slot == DimPrimSSRFNetScheme {
			continue
		}
		if v[i] > 0 {
			return false
		}
	}
	return true
}

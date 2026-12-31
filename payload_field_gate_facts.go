//go:build minirehs_regions

package secvec

import (
	"sync"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/vecplan"
)

// This standalone subscription has no detector, model or frame owner.
// All the selected term, record, name and envelope views are registered
// before the first input arrives.
var compiledFieldObservations = sync.OnceValues(func() (*ragel.Program, error) {
	var subscription error
	p, e := ragel.CompileMergedWithOptions(nil, ragel.ModuleFunc{
		ModuleName: "field_observations", Build: func(b *ragel.Builder) {
			b.ObserveMask(fieldLexMask)
			registerRegionLiterals(b)
			if subscription = b.ObserveReference(destinationSyntax); subscription == nil {
				subscription = b.ObserveClassifier(vecplan.ScopedRelations())
			}
		}})
	if e != nil {
		return nil, e
	}
	if subscription != nil {
		return nil, subscription
	}
	return p, nil
})

const (
	qualifiedPrefix uint8 = 1 << iota
	commandPrefix
	displayPrefix
)

func fieldHeadBits(v ragel.LiteralProjection) (uint8, bool) {
	bits, ok := v.Classes(islandTrackClassifier)
	return uint8(bits), ok
}
func columnGateBits(v ragel.LiteralProjection) (uint64, bool) {
	bits, ok := v.Mask(fieldColdGateMask)
	return bits[0], ok
}
func fieldDisplay(v ragel.LiteralProjection, m *[4]uint64) bool {
	f, ok := displayClasses.Capture(v)
	if !ok {
		return false
	}
	veto := vecplan.TextBinary | vecplan.TextScheme | vecplan.TextRepeated
	if f.Bytes >= 4 {
		veto |= vecplan.TextEnvelope
	}
	if f.Bytes >= 6 {
		veto |= vecplan.TextCommand
	}
	if maskHas(m, '.') {
		veto |= vecplan.TextKeyPart
	}
	return f.Classes&veto == 0
}

// A negative is allowed only when syntax, lexical channels and
// transport alphabet agree. Missing facts never suppress a consumer.
func wireSubscription(v ragel.LiteralProjection, view ragel.ViewProfile) bool {
	cold, known := columnGateBits(v)
	terms, declared := v.Mask(fieldWireGateMask)
	if !declared || !known || terms[0]|terms[1] != 0 || cold&(1<<cgBitFactoryTail|1<<cgBitWireMagic|1<<cgBitWireYAML|1<<cgBitPHPObj|1<<cgBitViewState) != 0 {
		return true
	}
	if view.High > 0 || view.Width > 64 {
		return true
	}
	m := view.Mask
	const ordinary = uint64(0x03ffffff)<<1 | uint64(0x03ffffff)<<33
	return m[0]&^((uint64(1)<<10-1)<<'0'|1<<'-') != 0 || m[1]&^(ordinary|1<<('_'-64)) != 0
}

func pathSubstitution(m *[4]uint64) bool {
	return maskHas(m, 96) || maskHas(m, '$') && maskHas(m, '(') && maskHas(m, ')')
}
func pathEvidenceNeeded(m *[4]uint64) bool {
	return pathSubstitution(m) || maskHas(m, '.') || maskHas(m, '%') || maskHas(m, '\\') || m[2]|m[3] != 0
}
func fileGatePlan(m *[4]uint64) *ragel.PathNameSpec {
	p := *httpPathNameSpec
	if !pathSubstitution(m) {
		p.SubExprWordClassifier = nil
	}
	if !maskHas(m, '%') && !maskHas(m, '\\') && m[2]|m[3] == 0 {
		p.ControlMask = nil
		p.DotAliasMask = nil
		p.DotAliasTokens = nil
		p.StripTokens = nil
	}
	if !maskHas(m, '/') && !maskHas(m, '\\') {
		p.PrefixMask = nil
	}
	return &p
}

func filenameEvidence(f ragel.PathNameFacts, uploaded bool) bool {
	const exec = fieldplan.ExtExec
	disguised := f.AttrExtBits | f.AltDotExtBits | f.StreamExtBits | f.NulPrefixExtBits | f.TrailingExtBits | f.QuotedExtBits | f.MultibyteQuoteExtBits | f.MultibyteTailExtBits | f.PaddedDotExtBits | f.PaddedTailExtBits
	if disguised&exec != 0 {
		return true
	}
	if f.LastExtBits&fieldplan.ExtTail != 0 && (f.PrevExtBits|f.Prev2ExtBits)&exec != 0 {
		return true
	}
	return f.LastExtBits&exec != 0 && (uploaded || f.HasDotDot || f.HasAttrDotDot || f.HasControlUnicode || f.HasColonDataStream || f.HasTrailingDotOrWS)
}
func mayHaveJSON(m *[4]uint64) bool {
	return maskHas(m, '{') || maskHas(m, '[') || maskHas(m, '\\') || m[2]|m[3] != 0
}
func mayHaveQuotedRecord(v ragel.ViewProfile) bool {
	return v.Width >= 2 && (maskHas(&v.Mask, '{') || maskHas(&v.Mask, '[') || maskHas(&v.Mask, '"') || maskHas(&v.Mask, '\\'))
}

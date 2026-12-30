//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/vecplan"
)

const (
	recPrefixTransfer  = vecplan.RecPrefixTransfer
	recPrefixProtocol  = vecplan.RecPrefixProtocol
	recPrefixHTTP      = vecplan.RecPrefixHTTP
	recPrefixRootGroup = vecplan.RecPrefixRootGroup
	recDot             = vecplan.RecDot
	recHyphen          = vecplan.RecHyphen
	recSlash           = vecplan.RecSlash
	recRich            = vecplan.RecRich
)

var fieldRecordPlans = [2]*ragel.RecordPlan{vecplan.FieldRecord(false, extensionTails, artifactPath), vecplan.FieldRecord(true, extensionTails, artifactPath)}
var recordForms = vecplan.RecordForms(fieldRecordPlans[1], fieldLexMask)

const (
	recordChecked byte = 1 << iota
	recordObject
	recordObjectList
	recordAny
)

func recordStringChecks(f *ragel.RecordString, x *ragel.RecordTextFacts) fielddecision.RecordCheck {
	// Bare terminal terms have no dot, so any such hit in a dotted value
	// is strictly after byte zero, even for a dot in the first position.
	v := fielddecision.RecordText{
		Length:         f.End - f.Start,
		Element:        f.Element,
		Rich:           f.Tags&recRich != 0,
		Transfer:       f.Prefixes&(1<<recPrefixTransfer) != 0,
		Protocol:       f.Prefixes&(1<<recPrefixProtocol) != 0,
		HTTP:           f.Prefixes&(1<<recPrefixHTTP) != 0,
		Dot:            f.Tags&recDot != 0,
		LeadingDot:     x.FirstTags&recDot != 0,
		TrailingDot:    x.LastTags&recDot != 0,
		RepeatedDot:    f.Repeated&recDot != 0,
		Terminal:       x.Terminal[0]&(1<<suffixExec) != 0,
		RepeatedHyphen: f.Repeated&recHyphen != 0,
		Slash:          f.Tags&recSlash != 0,
		RepeatedSlash:  f.Repeated&recSlash != 0,
		FurtherSlash:   f.RepeatedAgain&recSlash != 0,
		Preview:        x.Preview,
	}
	if check := v.Check(); check != fielddecision.RecordPath {
		return check
	}
	m := &f.Mask
	path := fielddecision.RecordPathFacts{
		Length:            v.Length,
		SingleDirectories: x.SingleDirectories,
		LongestRepeat:     x.LongestRepeat,
		LeafDots:          x.LeafSeparators,
		Simple:            uploadPathAlphabet(m),
		Dot:               v.Dot,
		Chained:           x.InnerClasses&(fieldplan.ExtExec|fieldplan.ExtInner) != 0,
		EmptyLeaf:         x.LeafWidth == 0,
		DotLeaf:           x.LeafStartsSeparator,
		Root:              x.FirstTags&recSlash != 0,
		Several:           x.Separators >= 2,
		RootGroup:         f.Prefixes&(1<<recPrefixRootGroup) != 0,
		Tilde:             maskHas(m, '~'),
		Matrix:            maskHas(m, ';'),
		Query:             maskHas(m, '?'),
		Space:             maskHas(m, ' '),
		Colon:             maskHas(m, ':'),
		Assignment:        maskHas(m, '='),
		Pipe:              maskHas(m, '|'),
	}
	return path.Check()
}

// Only compound forms whose meaning still depends on ordered subspans
// reach a byte consumer. No complete or provisional role is cached here.
func verifyRecordPath(view []byte, f *ragel.RecordString, check fielddecision.RecordCheck) bool {
	v := view[f.Start:f.End]
	mask := f.Mask
	foldPreScanMask(&mask)
	if check&fielddecision.RecordFilename != 0 && uploadFilenameMasked(v, false, &mask).family != "" {
		return false
	}
	return check&fielddecision.RecordResource == 0 || fieldResourcePathProofMasked(v, "", &mask).family == ""
}

// A record can satisfy several consumers. Do not let a provisional
// value or an incomplete parse certify a whole field.
const checkedRecordRoles = recordChecked | recordChecked<<4

// A complete record produces both independent roles. The low nibble is
// the argument profile, the high nibble is the cookie profile. Only
// committed structure may supply facts to either consumer.
func fieldRecordRoles(view []byte, spaces bool) byte {
	n := len(view)
	plan := fieldRecordPlans[0]
	if spaces {
		plan = fieldRecordPlans[1]
	}
	r := plan.Read(view)
	var v ragel.RecordString
	var x ragel.RecordTextFacts
	for r.NextText(&v, &x) {
		check := recordStringChecks(&v, &x)
		if check == fielddecision.RecordDecline || check != fielddecision.RecordOK && !verifyRecordPath(view, &v, check) {
			return checkedRecordRoles
		}
	}
	profiles := r.AcceptedProfiles()
	if profiles == 0 {
		return checkedRecordRoles
	}
	form := recordAny
	if !r.HasRootScalar() {
		form |= recordObjectList
		if !r.RootArray() && n >= 7 {
			form |= recordObject
		}
	}
	roles := checkedRecordRoles
	if profiles&1 != 0 && (spaces || r.RootArray() || n <= 1536) {
		roles |= form
	}
	if profiles&2 != 0 {
		roles |= form << 4
	}
	return roles
}

func fieldRecordShape(view []byte, spaces, cookie bool) byte {
	roles := fieldRecordRoles(view, spaces)
	if cookie {
		return roles >> 4
	}
	return roles & 15
}

// Complete raw and normalized tracks are the only cache keys. Private
// decoders and subspans always use a separate, uncached reader. Each
// role has a nibble so a permissive cookie shape cannot certify a body.
func (m *httpFieldMeta) recordForm(view []byte, decoded, cookie bool, required byte) bool {
	if len(view) < 2 || (view[0] != '{' && (view[0] != '[' || required == recordObject)) {
		return false
	}
	slot := &m.rawRecord
	if decoded {
		slot = &m.normRecord
	}
	if *slot == 0 {
		*slot = fieldRecordRoles(view, true)
	}
	if cookie {
		required <<= 4
	}
	return *slot&required != 0
}

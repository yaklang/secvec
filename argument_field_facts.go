//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	fd "github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

// Preserve unbound evidence separately. A hint must never inherit another
// field's shadow basis, even when it precedes the first bound observation.
type argumentProofOrder struct {
	Evidence, Hint HTTPBehaviorEvidence
	Basis          HTTPBehaviorBasis
}

func (s *argumentProofOrder) merge(e HTTPBehaviorEvidence, basis HTTPBehaviorBasis, shadow bool) {
	if e.Kind == 0 {
		return
	}
	if basis == HTTPBasisUnknown {
		if s.Hint.Kind == 0 {
			s.Hint = e
		}
		return
	}
	if s.Evidence.Kind == 0 {
		s.Evidence = e
		if shadow {
			s.Basis = basis
		}
	}
}

// Negative admission requires both an observed prefix and the entire ASCII
// field. A classifier cannot prove anything about a high-byte spelling.
func (k httpKeyFacts) destinationCandidate(width int, stats ragel.StreamStats, prefix uint64, known bool) bool {
	if !known || stats.BytesTotal != width || stats.HighBytes != 0 || k.binding == 0 {
		return true
	}
	return prefix != 0 || stats.RawTrim.LeadWS != 0 || vecplan.Binding(k.binding)&vecplan.BindingFileLead != 0 || k.link()
}

// A literal plus in a cookie is not a form substitution. A separate
// percent escape, or uppercase payload spelling, needs its own proof.
func cookiePlusOnly(part ragel.FlowPart, f *ragel.FieldFacts) (bool, bool) {
	if f == nil || part != plans.FlowCookieValue {
		return false, false
	}
	raw := &f.Raw
	if raw.Bytes != f.RawEnd-f.RawStart || raw.Delivery != 0 || raw.Status&(ragel.Overflow|ragel.Truncated) != 0 {
		return false, false
	}
	const capitals uint64 = ((1 << 26) - 1) << ('A' - 64)
	return raw.ContainsByte('+') && !raw.ContainsByte('%') && raw.Mask[1]&capitals == 0, true
}

// The active HTTP interpreter may be the derived view. Global blockers
// and operations on the raw view survive that choice.
type argumentExecutionFacts uint16

func (v argumentExecutionFacts) selectView(normalized bool) (quiet, http, header, native, global, blocked bool) {
	bits := uint16(v)
	header = bits&fd.ExecHeader != 0
	native = bits&fd.ExecNative != 0
	global = bits&(fd.ExecHeader|fd.ExecNative|fd.ExecProgram) != 0
	stop := global || bits&fd.ExecRawOperation != 0 || normalized && bits&fd.ExecDecodedOperation != 0
	http = bits&fd.ExecRawHTTP != 0
	if normalized {
		http = bits&fd.ExecDecodedHTTP != 0
	}
	blocked = stop || http
	quiet = bits&(fd.ExecZero|fd.ExecChecked) != 0 && !blocked && bits&fd.ExecRawHTTP == 0
	return
}

// Morphology cannot discharge the execution subscription. In particular
// a previous field's empty sketch is never a proof about the next one.
func argumentExecutionFor(e fd.Effects) argumentExecutionFacts {
	return argumentExecutionFacts(e.Execution(true))
}

type argumentAdmission struct {
	Location                                                  ParamLocation
	Literal, Truncated, Fenced, Verify, Screen, CleanSpelling bool
}

func (a argumentAdmission) project(e fd.Effects) (full, other, obfuscation bool, carrier uint16) {
	full = !a.Truncated
	if !e.Known {
		return full, true, false, 0
	}
	if e.Zero {
		return full, false, false, fd.ExecZero
	}
	if !a.Verify {
		return
	}
	flags := argumentExecutionFor(e)
	if a.Literal || !a.Screen {
		carrier = uint16(flags)
	}
	quiet, _, _, _, _, _ := flags.selectView(e.HasDecoded)
	obfuscation = a.Screen && !a.Fenced && a.CleanSpelling && !quiet
	other = a.Screen && !a.Truncated && !a.Literal && a.Location != LocCookie && !quiet
	return
}

// A clean sparse morphology discharges the shape vetoes only on the
// physical occurrence for which the proof was emitted. Interrupted
// tokens remain independent evidence on both tracks.
type argumentMorphologyProof struct {
	index          int
	checked, clean bool
}

func (p argumentMorphologyProof) execution(index int, effects fd.Effects) argumentExecutionFacts {
	if p.checked && p.clean && p.index == index {
		const excluded = fd.Launch | fd.Header | fd.Native | fd.Program
		effects.Raw &^= excluded
		effects.Decoded &^= excluded
		effects.Base64 &^= excluded
	}
	return argumentExecutionFor(effects)
}

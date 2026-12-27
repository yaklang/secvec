//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

type scalarAdmission struct {
	kind           scalarKind
	strict, listed bool
	column         scalarColumn
}

func (a *scalarAdmission) sparseShape() (uint8, float32) {
	switch a.kind {
	case cleanNumber:
		return DimNumericPurity + 1, 1
	case cleanHex:
		return DimHashLike + 1, 1
	case cleanIdent:
		d := &a.column.source.Distribution
		if int(d.Counts[fieldplan.LaneLower])+int(d.Counts[fieldplan.LaneUpper]) == d.Width {
			return DimAlphaIdentPurity + 1, 1
		}
		return DimAlphaIdentPurity + 1, .32
	case cleanTimestamp:
		return DimURIPathLike + 1, .9
	}
	return DimAlphaIdentPurity + 1, .24
}

// The terminal, exact protocol identity and extended spelling retain
// their original precedence. All have the same source identity. There
// is no byte capability on this side of the projection boundary.
func projectScalarObserver(rawLen int, shape uint8, fit float32, literal, windows bool, atom terminal, admission *scalarAdmission, entry *httpConstHeaderEntry, bv *PVec2x, pending *pendingSpectrum) (ragel.SyntaxWindow, bool) {
	if literal {
		atom.literal()
	}
	if atom.sparseAdmitted() {
		commitTerminal(&atom, bv, pending)
		return ragel.SyntaxWindow{}, atom.decimal()
	}
	if entry != nil {
		*bv = entry.prefix
		var win ragel.SyntaxWindow
		if windows {
			win = entry.window
		}
		return win, false
	}
	if admission != nil && admission.strict {
		admission.column.commit(admission.kind, false, bv, pending)
		var win ragel.SyntaxWindow
		if windows {
			win = admission.column.window(bv[DimSymbolDensity] != 0)
		}
		return win, false
	}
	if shape > 0 {
		bv[shape-1] = fit
	}
	bv[DimPayloadLenLog], bv[DimShannonEntropy] = zeroSignalLenAndEnt(rawLen)
	if pending != nil {
		pending.n = rawLen
	}
	return ragel.SyntaxWindow{}, false
}

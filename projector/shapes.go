package projector

import (
	"math"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/vecplan"
)

// Shape carries the settled form and numeric observations for one spelling.
// It is shared by standalone and message projections.
type Shape struct {
	Forms                   uint64
	Trimmed, Spaces, Points int
	Prefixed, Padded        bool
}

const (
	ShapeBoolLit uint64 = 1 << (32 + iota)
	ShapePureInt
	ShapePureFloat
	ShapePureAlpha
	ShapeCleanIdent
	ShapeStandardUUID
	ShapePureHex
	ShapeTrailingDotJWT
	ShapeJWTBody
)

func (x Shape) NumericPurity(origLen, digits, symbols, alphas int) float32 {
	if x.Trimmed == 0 {
		return 0
	}
	if x.Forms&ShapeBoolLit != 0 {
		return 0.80
	}
	if x.Forms&ShapePureInt != 0 {
		return 1.0
	}
	if x.Forms&ShapePureFloat != 0 {
		return 0.90
	}
	if digits == 0 || alphas > 0 || symbols > 1 {
		return Clamp(0.25 * float64(digits) / float64(origLen))
	}
	return Clamp(0.42 * float64(digits) / float64(origLen))
}

func (x Shape) AlphaIdentPurity(origLen, alphas, digits, symbols, spaces int) float32 {
	trimLen := x.Trimmed
	if trimLen == 0 || alphas == 0 {
		return 0
	}
	if x.Forms&ShapePureAlpha != 0 {
		return 1.0
	}
	if x.Forms&ShapeCleanIdent != 0 {
		if trimLen >= 16 && digits*2 >= trimLen {
			return 0.35
		}
		return 0.85
	}
	if trimLen <= 4 && symbols == 1 && x.Points == 1 && alphas >= 1 && alphas+digits+1 == trimLen {
		return 0.85
	}
	if symbols == 0 && digits == 0 && spaces > 0 && alphas+spaces == origLen {
		return 0.65
	}
	return Clamp(0.35 * float64(alphas) / float64(origLen))
}

func (x Shape) HashUUIDLike(digits, alphas int) float32 {
	if x.Forms&ShapeStandardUUID != 0 {
		return 1.0
	}
	trimLen := x.Trimmed
	if trimLen >= 16 && x.Forms&ShapePureHex != 0 && digits > 0 && alphas > 0 {
		switch trimLen {
		case 16, 24, 32, 40, 48, 56, 64, 96, 128:
			return 0.98
		default:
			if trimLen%2 == 0 {
				return 0.80
			}
		}
	}
	return 0
}

func (x Shape) B64JWTLike(origLen, b64Chars, uppers, lowers, digits, caseFlips, decodedB64Len int) float32 {

	if x.Forms&ShapeTrailingDotJWT != 0 || x.Forms&ShapeJWTBody != 0 {
		// The accepting states admit whitespace only outside the token.
		// Spaces counts all six bytes in morphWS, even for long runs.
		// A bare token begins with 'e', so the first non-space byte
		// disambiguates the case-insensitive prefix without a length DFA.
		tokenLen := origLen - x.Spaces
		if x.Prefixed {
			tokenLen -= len("Bearer")
		}
		if tokenLen >= 12 {
			return 1.0
		}
		return 0
	}
	n := x.Trimmed
	// A whole-input Base64 match has no whitespace or Bearer prefix.
	if n < 12 || b64Chars != origLen || uppers == 0 || lowers == 0 {
		return 0
	}
	hasEqSuf := x.Padded
	if digits > 0 || hasEqSuf {
		score := 0.72
		if n%4 == 0 {
			score += 0.18
		}
		if hasEqSuf {
			score += 0.10
		}
		return Clamp(score)
	}
	if n >= 24 && n%4 == 0 && uppers >= 4 && lowers >= 8 && (decodedB64Len >= 12 || caseFlips >= 6) {
		return 0.90
	}
	return 0
}

func (p *Projection) finalize() {
	p.known[0] = 1<<60 - 1
	p.known[1] = 1<<(Dim2xHasHTTPCtx-64) - 1
	p.complete = true
}

func (p *Projection) shapes(v *ragel.ViewFacts) {
	t, s := &v.Terminal, &v.Surface
	r := &t.Rollup
	n := r.Width
	half := n / 2
	var l1 float64
	if half >= 4 {
		for _, c := range r.Groups {
			l1 += math.Abs(float64(c.Head)/float64(half) - float64(c.Total-c.Head)/float64(n-half))
		}
	}
	p.set(DimHeadTailDiverge, Clamp(.5*l1))
	count := func(i int) int { return int(byte(r.Counts >> (8 * i))) }
	digits, upper, lower := count(fieldplan.LaneDigits), count(fieldplan.LaneUpper), count(fieldplan.LaneLower)
	alpha := upper + lower
	spaces := int(s.Totals[vecplan.SpaceCount])
	high := int(s.Totals[vecplan.HighCount])
	x := Shape{
		Forms:  ((t.Forms / fieldplan.TextBool) & 127) * ShapeBoolLit,
		Points: int(s.Totals[vecplan.PointCount]), Trimmed: s.Trimmed, Spaces: spaces,
		Padded: t.Forms&fieldplan.TextPadded != 0,
	}
	p.set(DimNumericPurity, x.NumericPurity(n, digits, s.Count, alpha))
	p.set(DimAlphaIdentPurity, x.AlphaIdentPurity(n, alpha, digits, s.Count, spaces))
	p.set(DimHashLike, x.HashUUIDLike(digits, alpha))
	if x.Points < 2 {
		b64 := x.B64JWTLike(n, int(s.Totals[vecplan.CarrierCount]), upper, lower, digits, count(fieldplan.LaneFlips), 0)
		p.set(DimB64JWTLike, b64)
		if b64 >= .85 && p.Vector[DimAlphaIdentPurity] > .28 {
			p.set(DimAlphaIdentPurity, .28)
		}
	}
	p.set(DimNaturalTextLike, NaturalTextLike(n, s.ValidUTF8, high, alpha, count(fieldplan.LaneVowels), spaces, s.Count))
	bin := float64(s.Totals[vecplan.ControlCount]) / float64(n)
	if !s.ValidUTF8 {
		bin += float64(high) / float64(n)
	}
	p.set(DimBinaryCtrlRatio, Clamp(bin*2.5))
	if t.StatisticsOnly || v.Status != 0 || v.Words != 0 || v.Classes != 0 || s.Unclosed || s.Imbalance != 0 {
		return
	}
	// Whole forms use only the compatible projection domains. A complete
	// balanced call also needs the local production at the same spelling.
	switch {
	case n <= 23 && t.RunHits == 0 && t.Forms&fieldplan.TextPhrase != 0:
		// In this grammar the connective can satisfy only the first
		// step of a two-step chain. Preserve that partial contribution.
		if t.Forms&fieldplan.TextInnerConnective != 0 {
			weight := ChainScore(0, .5)
			p.set(DimPrimSQLFunc, weight)
			p.set(Dim2xSubSQLiTimeError, weight)
		}
		if p.Vector[DimNaturalTextLike] >= .68 {
			p.set(Dim2xSuppressProse, .94)
		}
	case n <= 23 && t.FollowedHits == 0 && t.Forms&fieldplan.TextCalls != 0 && vecplan.Project(*v).Has(vecplan.Call):
	case n <= 23 && t.Forms&fieldplan.TextDigitsPoint != 0:
	default:
		return
	}
	p.finalize()
}

// ChainScore weights a terminal hit or the fraction of the chain committed so far.
func ChainScore(hits uint16, depth float32) float32 {
	if hits > 0 {
		return Clamp(0.80 + 0.12*float64(hits))
	}
	if depth > 0 {
		return depth * 0.56
	}
	return 0
}

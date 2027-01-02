package vecplan

import "github.com/yaklang/minirehs/ragel"

// Bounded contexts are common to payloads and protocol fields. The left
// side is written in reverse consumption order. A serial comma requires a
// comma between the preceding words as well.
var operandWindow = func() *ragel.NeighborhoodPlan {
	const alpha = "[a-zA-Z]"
	const word = alpha + "{2,32}"
	const pair = " (" + word + " ,?" + word + "|," + word + " ," + word + ")"
	const label = "[|] " + alpha + "{2,}( " + alpha + "{2,})*"
	const end = "\"[,}]"
	letters := []ragel.NeighborhoodClass{{Expression: alpha + "{3}", Limit: 3}}
	p, e := ragel.CompileNeighborhood(ragel.NeighborhoodSpec{
		Tracks: ragel.TrackMaskRaw | ragel.TrackMaskDecoded, MinBefore: 3, MinWidth: 5, First: letters, Last: letters,
		Before: []ragel.NeighborhoodClass{
			{Expression: alpha + "{3}", Limit: 3},
			{Expression: alpha + "{3,24}\":\"" + alpha, Limit: 28},
			{Expression: pair, Limit: 68, Whole: true},
			{Expression: pair + "[ \"]", Limit: 69},
		},
		Leading: []ragel.NeighborhoodClass{
			{Expression: "[|]" + alpha, Limit: 2},
			{Expression: ";" + alpha, Limit: 2},
			{Expression: "& " + alpha, Limit: 3},
		},
		Trailing: []ragel.NeighborhoodClass{
			{Expression: "[|]", Limit: 1}, {Expression: ";", Limit: 1}, {Expression: "\"", Limit: 1}, {Expression: " ", Limit: 1},
		},
		After: []ragel.NeighborhoodClass{
			{Expression: alpha + "{3}", Limit: 3},
			{Expression: alpha + "{3,24}[|]" + alpha + "{3}", Limit: 28},
			{Expression: alpha + "{3,24};" + alpha + "{3}", Limit: 28},
			{Expression: "[,}]", Limit: 1},
			{Expression: label, Limit: 50, Whole: true},
			{Expression: label + end, Limit: 51},
			{Expression: label + "\\\\n" + end, Limit: 53},
		},
	})
	if e != nil {
		panic(e)
	}
	return p
}()

func DeclareOperandWindow(b *ragel.Builder, id ragel.ChainID) {
	if e := b.ObserveNeighborhood(id, operandWindow); e != nil {
		panic(e)
	}
}

// OperandFacts contains only independent summaries and boundary facts.
// It stays valid after the field, its decoded coordinates and the lane expire.
type OperandFacts struct {
	Width, Letters, Spaces, Symbols            int
	Mask                                       [4]uint64
	Object, Array, Aligned                     bool
	StartsWord, EndsWord, LeftWord, RightWord  bool
	BarPair, SemiPair, Property, NextSeparator bool
	JoinedWords, QuotedEnd, LabelEnd, PlainEnd bool
}

func CaptureOperand(a ragel.ActionFacts, tr ragel.TrackKind, id ragel.ChainID, st *ragel.StreamStats, c ragel.DecodedCoordinates) (OperandFacts, bool) {
	n, ok := a.Neighborhood(tr, id, operandWindow)
	if !ok || st == nil {
		return OperandFacts{}, false
	}
	f := OperandFacts{Width: st.BytesTotal, Mask: st.RawByteMask, Letters: st.Alphas, Spaces: st.Spaces, Symbols: st.Symbols, Aligned: true}
	trim := &st.RawTrim
	if tr == ragel.TrackDecoded {
		f.Width, f.Mask, f.Letters, f.Spaces, f.Symbols = st.NormLen, st.NormByteMask, st.NormAlphas, st.NormSpaces, st.NormSymbols
		trim = &st.NormTrim
		from, to := a.UnfencedSpan(tr, id)
		x, z := c.Original(int(from), int(from)+1)
		i, j := c.Original(int(to)-1, int(to))
		f.Aligned = z-x == j-i && i-z == int(to-from)-2
	}
	if trim.LeadWS == 0 && trim.TrailWS == 0 {
		f.Object = trim.FirstByte == '{' && trim.LastByte == '}'
		f.Array = trim.FirstByte == '[' && trim.LastByte == ']'
	}
	f.StartsWord, f.EndsWord = n.First&1 != 0, n.Last&1 != 0
	f.LeftWord, f.RightWord = n.Before&1 != 0, n.After&1 != 0
	f.BarPair, f.SemiPair = n.Leading&n.Trailing&1 != 0, n.Leading&n.Trailing&2 != 0
	f.Property = n.Before&2 != 0
	f.NextSeparator = f.BarPair && n.After&2 != 0 || f.SemiPair && n.After&4 != 0
	f.JoinedWords = n.Leading&4 != 0 && n.Before&12 != 0
	f.QuotedEnd = n.Trailing&4 != 0 && n.After&8 != 0
	f.PlainEnd = n.Trailing&8 != 0 && n.After&16 != 0
	f.LabelEnd = n.Trailing&8 != 0 && n.After&96 != 0
	return f, true
}

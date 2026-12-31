package vecplan

import "github.com/yaklang/minirehs/ragel"

// LinkObservations binds one anchored group and one delimited field to
// the same literal machine. Only the latter is case-sensitive.
type LinkObservations struct {
	group, field ragel.SuffixObservation
}

var linkReject = func() *ragel.LiteralMask {
	m, err := ragel.CompileLiteralMask([]ragel.LiteralBit{
		{Bit: 0, Text: "%253b"}, {Bit: 0, Text: "%22"}, {Bit: 0, Text: "%00"},
	})
	if err != nil {
		panic(err)
	}
	return m
}()

const linkTag = "javascript:"

// A whole-column match cannot be inferred from a prefix or a match in a
// nested value. Keep the closed expression distinct from the list grammar.
var exactLink = func() *ragel.TrackClassifier {
	c, err := ragel.CompileASCIIClassifier([]string{"javascript:(;| ?void\\((0|'0')\\);?)"}, 96)
	if err != nil {
		panic(err)
	}
	return trackForms(c, ragel.TrackMaskRaw|ragel.TrackMaskDecoded, 0)
}()

func (l LinkObservations) Constant(a ragel.ActionFacts, tr ragel.TrackKind) bool {
	v, ok := a.Classes(tr, exactLink)
	return ok && v&1 != 0
}

func DeclareLinks(b *ragel.Builder, head ragel.Expr) LinkObservations {
	if err := b.ObserveClassifier(exactLink); err != nil {
		panic(err)
	}
	compile := func(expr ...string) *ragel.ASCIIClassifier {
		c, err := ragel.CompileASCIIClassifier(expr, 64)
		if err != nil {
			panic(err)
		}
		return c
	}
	bind := func(name string, trigger ragel.Expr, spec ragel.SuffixSpec) ragel.SuffixObservation {
		p, e := ragel.CompileMatchedSuffix(spec)
		if e != nil {
			panic(e)
		}
		obs, e := b.ObserveFirstSuffix(name, trigger, p)
		if e != nil {
			panic(e)
		}
		return obs
	}
	group := bind("link_call", head, ragel.SuffixSpec{
		Tracks: ragel.TrackMaskRaw | ragel.TrackMaskDecoded, AtStart: true,
		Head:  compile("[ \t]*[a-zA-Z_$][a-zA-Z0-9_$.]*"),
		Group: &ragel.SuffixGroup{Open: '(', Close: ')', Quotes: "'\"\x60", Escape: '\\', Trailing: "; \t"},
	})
	const literal = "void\\(0\\)"
	const opt = "(" + literal + ")?;?"
	field := bind("link_assignment", b.Lit("="+linkTag), ragel.SuffixSpec{
		Tracks: ragel.TrackMaskDecoded, Head: compile(opt, opt+"&", literal+";?\""), Prefix: 2,
	})
	b.ObserveMask(linkReject)
	return LinkObservations{group, field}
}

func (l LinkObservations) Group(a ragel.ActionFacts, tr ragel.TrackKind, id ragel.ChainID) bool {
	start, z := a.UnfencedSpan(tr, id)
	pos, bits := l.group.Result(a, tr)
	return start == 0 && z > 0 && pos == int(z) && bits != 0
}

// Inert compares the same completion and delimiter in the decoded track
// and proves the physical outer quote separately in original coordinates.
func (l LinkObservations) Inert(a ragel.ActionFacts, st *ragel.StreamStats, id ragel.ChainID, raw ragel.LiteralProjection, coords ragel.DecodedCoordinates) bool {
	const tr = ragel.TrackDecoded
	if !st.HasDecoded || st.NormLen < 4 || st.B64Len != 0 || a.Chain(ragel.TrackRaw, id).Hits != 0 || a.Chain(tr, id).Hits != 1 {
		return false
	}
	from, to := a.UnfencedSpan(tr, id)
	pos, bits := l.field.Result(a, tr)
	if from < 1 || int(to) != pos || int(to-from) != len(linkTag) || bits == 0 {
		return false
	}
	reject, ok := raw.Mask(linkReject)
	if !ok || reject[0]|reject[1] != 0 {
		return false
	}
	r, n := &st.RawTrim, &st.NormTrim
	if st.NormLen > pos && st.BytesTotal >= 2 && st.Freq['"'] == 2 && r.LeadWS|r.TrailWS|n.LeadWS|n.TrailWS == 0 &&
		r.FirstByte == '"' && r.LastByte == '"' && n.FirstByte == '"' && n.LastByte == '"' {
		if bits&4 == 0 {
			return false
		}
		lo, hi := coords.Original(st.NormLen-1, st.NormLen)
		return lo == st.BytesTotal-1 && hi == st.BytesTotal
	}
	return bits&3 != 0
}

//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/projector"
)

// scalarWordColumn is a reduction over a single view. A word never owns
// spelling bytes, and a list decision is published only at field commit.
type scalarWordColumn struct {
	parts fielddecision.ScalarParts
	words int
}

func (x *scalarWordColumn) start(width int) {
	*x = scalarWordColumn{parts: fielddecision.StartParts(width)}
}
func (x *scalarWordColumn) observe(w ragel.TextWord) {
	x.words++
	x.parts = x.parts.Add(fielddecision.Part{
		Start: w.Start, End: w.End, RawStart: w.RawStart, RawEnd: w.RawEnd, Final: w.Final,
		Dot: w.Before == fieldplan.DotGap, Tilde: w.Before == fieldplan.TildeGap, Pipe: w.Before == fieldplan.PipeGap, ColonAfter: w.After == fieldplan.ColonGap,
		Digits: w.Tags&fieldplan.WordNonDigit == 0, Digit: w.Tags&fieldplan.WordDigits != 0, Letters: w.Tags&fieldplan.WordLetters != 0,
		Punctuation: w.Tags&ragel.Base64WordPunctuation != 0, Underscore: w.Tags&fieldplan.WordUnderscore != 0,
		LeadingZero: w.LeadingZero, Small: w.SmallDecimal, Number: int(w.Decimal), BaseHit: w.Hits&fieldplan.WordBaseHit != 0,
		PathHit: w.Hits&fieldplan.WordPathHit != 0, AnyHit: w.Hits != 0, Exact: w.Exact != 0, Preview: w.Preview, Section: w.Section,
		Header: w.Prefix&fieldplan.ScalarStreamHeader != 0, Carrier: w.Prefix&fieldplan.ScalarCarrierPrefix != 0, Action: w.Whole&fieldplan.ScalarAction != 0,
		Exec: w.Whole&fieldplan.ScalarExec != 0, Blocked: w.Whole&fieldplan.ScalarBlocked != 0, ExtraBlocked: w.Whole&fieldplan.ScalarExtraBlocked != 0,
		ShortZ: w.Whole&fieldplan.ScalarShortZ != 0, Hex: w.Whole&fieldplan.ScalarHexWord != 0, LettersAF: w.Whole&fieldplan.ScalarLettersWord != 0, UUID: w.Whole&fieldplan.ScalarUUIDWord != 0,
	})
}

type scalarColumnSummary struct {
	column         ragel.ColumnFacts
	selected       [12]int16
	parts          fielddecision.ScalarParts
	summary        fielddecision.PartSummary
	joined, listed bool
	pct            int
}

func (x *scalarWordColumn) commit(r *ragel.TextColumnResult, list, cookie, escapes bool) (v scalarColumnSummary) {
	c, ok := r.Raw, r.HasColumn
	if !ok || !c.Distribution.Complete || c.Distribution.Width != r.RawBytes {
		return
	}
	sketch, ok := r.Sketch, r.HasSketch
	if !ok || r.RawBytes < r.Bytes || (r.RawBytes-r.Bytes)%2 != 0 {
		return
	}
	v.column, v.selected, v.parts, v.pct = c, sketch, x.parts, (r.RawBytes-r.Bytes)/2
	v.summary = fielddecision.PartSummary{
		Complete: true, PairsOK: r.Pairs&(fieldplan.PairAlways|fieldplan.PairRepeated) == 0, WordsOK: x.words > 0,
		Joined: r.Forms&fieldplan.JoinedForm != 0, NotLoopback: r.Words&(1<<4) == 0,
		Plain: r.WireForms&fieldplan.PlainList != 0, Version: r.Forms&fieldplan.VersionForm != 0,
		Qualified: c.Exact != 0, WireList: list && r.WireForms&(fieldplan.PlainList|fieldplan.EscapedList) != 0 && r.WireForms&fieldplan.ListDate == 0,
		PlainList: r.WireForms&fieldplan.PlainList != 0, PermitEscapes: escapes, Cookie: cookie, Pipe: maskHas(&r.Mask, '|'),
		Tilde: maskHas(&r.Mask, '~'), Colon: maskHas(&r.Mask, ':'), Comma: maskHas(&r.Mask, ','), ViewWidth: r.Bytes,
	}
	v.joined, v.listed = v.parts.Candidates(v.summary)
	return
}

// projectScalarColumn materializes the same measured coordinates for
// short terminals and wide columns. Only channels and sketch may be delayed.
func projectScalarColumn(c *ragel.ColumnFacts, kind scalarKind, delay bool) (v PVec2x, keys ProjectionKeys, ok bool) {
	d := &c.Distribution
	if !d.Complete || d.OverLimit || d.Width < 1 || d.Width > fieldplan.MaxScalarWidth {
		return
	}
	atom := classifyTerminal(c.Terminal())
	if atom.admitted && atom.kind == kind {
		v = atom.project(delay)
		if delay {
			keys = ProjectionKeys{Width: d.Width, Channels: atom.stats.Channels, Sketch: atom.stats.Sketch}
		}
		return v, keys, true
	}
	projector.ScalarFeatures((*[128]float32)(&v), d, kind, c.Forms&fieldplan.ScalarBoolean != 0, false, false, 0)
	packed := projectColumnSpectrum(&v, d, delay)
	if delay && d.Width <= 256 {
		keys = ProjectionKeys{Width: d.Width, Channels: packed, Sketch: d.Sketch}
	} else {
		projector.FinishSketch((*[SketchDimCount]float32)(v[SketchDimStart:SketchDimStart+SketchDimCount]), d.Sketch, d.Width)
	}
	return v, keys, true
}

func (s *scalarWordColumn) reset() { *s = scalarWordColumn{} }

type scalarColumnResult struct {
	value   PVec2x
	keys    ProjectionKeys
	window  ragel.SyntaxWindow
	decimal bool
	shape   uint8
	fit     float32
}

func (c *scalarColumnSummary) project(kind scalarKind, delayed bool) (out scalarColumnResult, ok bool) {
	out.value, out.keys, ok = projectScalarColumn(&c.column, kind, delayed)
	if !ok {
		return
	}
	atom := classifyTerminal(c.column.Terminal())
	out.decimal = atom.decimal()
	out.window = c.column.Distribution.Syntax
	// Sparse role confidence is distinct from a maximum over vector
	// coordinates. Mixed identifiers and multipart labels have their
	// own learned input priors even when entropy is high.
	out.shape, out.fit = sparseRolePrior(kind, &c.column.Distribution)
	return
}
func (w *HTTPRegionWorkspace) sparseColumn(slot int, c ragel.ColumnFacts) (scalarColumnResult, bool) {
	if !w.context.screen || slot < 0 || slot >= len(w.frame.batch.slots) || slot >= len(w.views.fields) || w.views.fields[slot].identifier {
		return scalarColumnResult{}, false
	}
	t := classifyTerminal(c.Terminal())
	if !t.admitted {
		return scalarColumnResult{}, false
	}
	column := scalarColumnSummary{column: c}
	return column.project(t.kind, false)
}

// Merge a neutral window without giving it a rank or a field score.
func (w *HTTPRegionWorkspace) mergeNeutralWindow(win ragel.SyntaxWindow) {
	if !w.collectWindows {
		return
	}
	for i, v := range windowFeatures(win) {
		w.zeroSigWindow[i] = max(w.zeroSigWindow[i], v)
	}
}

func sparseRolePrior(kind scalarKind, d *ragel.Distribution) (uint8, float32) {
	axis := uint8(DimAlphaIdentPurity + 1)
	switch kind {
	case cleanHex:
		return DimHashLike + 1, 1
	case cleanNumber:
		return DimNumericPurity + 1, 1
	case cleanTimestamp:
		return DimURIPathLike + 1, .9
	case cleanIdent:
		letters := int(d.Counts[fieldplan.LaneLower]) + int(d.Counts[fieldplan.LaneUpper])
		if letters < d.Width {
			return axis, .32
		}
		return axis, 1
	case cleanDotTilde:
		return axis, .24
	}
	return 0, 0
}

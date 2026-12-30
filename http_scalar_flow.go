//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/internal/fieldplan"
)

const maxDelimitedScalarBytes = 384

// The reader supplies immutable word facts. Neither the reducer nor the
// policy can access spelling buffers or restart a matcher at a word.
func scalarPart(a ragel.TextWord) fielddecision.Part {
	return fielddecision.Part{
		Start: a.Start, End: a.End, RawStart: a.RawStart, RawEnd: a.RawEnd, Final: a.Final,
		Dot: a.Before == fieldplan.DotGap, Tilde: a.Before == fieldplan.TildeGap,
		Pipe: a.Before == fieldplan.PipeGap || a.After == fieldplan.PipeGap, ColonAfter: a.After == fieldplan.ColonGap,
		Digits: a.Tags&fieldplan.WordNonDigit == 0, Digit: a.Tags&fieldplan.WordDigits != 0,
		Letters: a.Tags&fieldplan.WordLetters != 0, Punctuation: a.Tags&ragel.Base64WordPunctuation != 0,
		Underscore:  a.Tags&fieldplan.WordUnderscore != 0,
		LeadingZero: a.LeadingZero, Small: a.SmallDecimal, Number: int(a.Decimal),
		BaseHit: a.Hits&fieldplan.WordBaseHit != 0, PathHit: a.Hits&fieldplan.WordPathHit != 0, AnyHit: a.Hits != 0, Exact: a.Exact != 0,
		Preview: a.Preview, Header: a.Prefix&fieldplan.ScalarStreamHeader != 0, Carrier: a.Prefix&fieldplan.ScalarCarrierPrefix != 0,
		Action: a.Whole&fieldplan.ScalarAction != 0, Exec: a.Whole&fieldplan.ScalarExec != 0,
		Blocked: a.Whole&fieldplan.ScalarBlocked != 0, ExtraBlocked: a.Whole&fieldplan.ScalarExtraBlocked != 0,
		ShortZ: a.Whole&fieldplan.ScalarShortZ != 0, Hex: a.Whole&fieldplan.ScalarHexWord != 0,
		LettersAF: a.Whole&fieldplan.ScalarLettersWord != 0, UUID: a.Whole&fieldplan.ScalarUUIDWord != 0,
		Section: a.Section,
	}
}

type scalarParts struct{ state fielddecision.ScalarParts }

func (s *scalarParts) accept(word ragel.TextWord) { s.state = s.state.Add(scalarPart(word)) }

type scalarProjection struct {
	dash, time     bool
	column         scalarColumn
	parts          fielddecision.ScalarParts
	summary        fielddecision.PartSummary
	joined, listed bool
	pct            int
}

type scalarSpelling struct {
	column     ragel.ColumnReader
	subscriber *morpheme.TerminalToken
	mode       morpheme.InputMode
}

func (s *scalarSpelling) reset() { *s = scalarSpelling{} }

func (s *scalarSpelling) project(raw []byte, t fieldplan.HTTPScalarPlan, list, cookie, allowPercent bool) (x scalarProjection) {
	r := t.Text.Start(t.Index)
	if list {
		if len(raw) > maxDelimitedScalarBytes {
			return scalarProjection{}
		}
		r = t.Text.StartPercentStream(t.Index, fieldplan.PercentDecoders().Container)
		if r.ObserveSpelling(t.Wire, nil) != nil {
			return scalarProjection{}
		}
	}
	if r.ObserveWords(t.Words) != nil || r.ObserveColumn(t.Column, ragel.FlowContent, &s.column, len(raw)) != nil {
		return scalarProjection{}
	}
	if s.subscriber != nil {
		if r.ObserveColumnReduction(s.subscriber, uint64(s.mode)) != nil {
			return scalarProjection{}
		}
	}
	parts := scalarParts{state: fielddecision.StartParts(len(raw))}
	status := r.FeedReduced(raw, true, parts.accept)
	f, ready := r.Column()
	if status != 0 || !ready {
		x.column.source.Distribution.Width = len(raw)
		return
	}
	x.column.source = f
	x.parts = parts.state
	x.dash = r.Forms&fieldplan.DashForm != 0 && r.RawBytes == 1
	x.time = r.Forms&fieldplan.TimeForm != 0 && r.RawBytes == r.Bytes
	carrier := r.RawBytes >= 8 && r.Forms&fieldplan.CarrierForm != 0 || r.RawBytes >= 28 && r.Forms&fieldplan.ArchiveForm != 0
	x.summary = fielddecision.PartSummary{
		Complete: f.Distribution.Complete, PairsOK: r.Pairs&(fieldplan.PairAlways|fieldplan.PairRepeated) == 0, WordsOK: r.Words&15 == 0,
		Joined: r.Forms&fieldplan.JoinedForm != 0 && !carrier, NotLoopback: r.Words&16 == 0, Plain: r.Bytes == r.RawBytes,
		Version: r.Forms&fieldplan.VersionForm != 0, ZeroOnly: r.Mask[0]&(uint64(0x3fe)<<'0') == 0, Reserved: r.Classes&fieldplan.ScalarDestination != 0,
		Qualified: f.Exact != 0, WireList: r.WireForms&fieldplan.EscapedList != 0 && (r.RawBytes < 19 || r.WireForms&fieldplan.ListDate == 0), PlainList: r.WireForms&fieldplan.PlainList != 0, PermitEscapes: allowPercent, Cookie: cookie,
		Pipe: maskHas(&r.Mask, '|'), Tilde: maskHas(&r.Mask, '~'), Colon: maskHas(&r.Mask, ':'), Comma: maskHas(&r.Mask, ','), ViewWidth: r.Bytes,
	}
	x.joined, x.listed = x.parts.Candidates(x.summary)
	if x.listed {
		x.pct = (r.RawBytes - r.Bytes) / 2
		if x.pct > 0 {
			x.column.selected, x.listed = r.ViewSketch()
			x.column.escapes = x.pct
		}
	}
	return
}

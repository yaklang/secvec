//go:build minirehs_regions

package secvec

import (
	"strings"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/internal/fieldplan"
)

const (
	edgeHex uint32 = 1 << iota
	edgeQuartet
	edgeDouble
	edgeUTF8
	edgeASCII
)
const (
	edgeFile uint64 = 1 << iota
	edgeFooter
)

// The observation is activated only for whole words. The two spellings
// of an encoded transport have different alphabets and output policies.
var wordEdges = func() *ragel.EdgePlan {
	var ends []ragel.Anchor
	for _, ext := range strings.Split(fieldplan.ExecSpellings+"|"+fieldplan.TailSpellings, "|") {
		ends = append(ends, ragel.Anchor{Text: "." + ext, FoldASCII: true})
	}
	ends = append(ends, ragel.Anchor{Text: "GBMB", Bit: 1})
	s := fieldplan.ScalarTransfers()
	p, err := ragel.CompileEdges(ragel.EdgeSpec{
		MinWidth: 5, MaxWidth: 4096, Reject: nonFieldWord,
		Prefix: fieldplan.EncodedStarts(), PrefixBytes: 24, Suffix: ends,
		Transfers: []ragel.HeadTest{
			{Plan: s, Hex: true}, {Plan: s, Strict: true}, {Plan: s, Groups: 2},
			{Plan: httpTextTransfer, UTF8: true}, {Plan: httpASCIITransfer},
		},
	})
	if err != nil {
		panic(err)
	}
	return p
}()

// Only complete negative witnesses can discharge a transport consumer.
// A positive prefix still needs the token, role and decoder budgets.
func wordNeedsTransfer(st *ragel.StreamStats, x ragel.EdgeResult) bool {
	n := st.BytesTotal
	if n < 8 {
		return false
	}
	head := st.RawTrim.FirstByte
	if mayBeHexTransferLead(n, head) || hexTransferSize(n, head) || transferShape(st) {
		return true
	}
	if n <= 344 && n%4 != 1 && x.Transfer&edgeDouble != 0 || n >= 12 && n <= 2048 && x.Transfer&edgeUTF8 != 0 ||
		n%4 == 0 && x.Transfer&edgeASCII != 0 {
		return true
	}
	if n > 384 || maskHas(&st.RawByteMask, '.') {
		return false
	}
	if n%2 == 0 && x.Transfer&edgeHex != 0 || n <= 344 && n%4 != 1 && x.Transfer&edgeQuartet != 0 {
		return true
	}
	// For one alphanumeric section only origin zero can start a
	// signature. A separator may introduce a distinct section.
	return n >= 12 && (x.Prefix != 0 || maskHas(&st.RawByteMask, '-') || maskHas(&st.RawByteMask, '_'))
}

func wordNeedsStructure(st *ragel.StreamStats, x ragel.EdgeResult, fx fielddecision.Effects) bool {
	n, lo := st.BytesTotal, st.RawTrim.FirstByte
	if n >= 6 && (lo&15 == 8 && lo >= 0x28 && lo <= 0x78 || n >= 28 && x.Suffix&edgeFooter != 0) {
		return true
	}
	if !maskHas(&st.RawByteMask, '.') {
		return false
	}
	return st.RawTrim.LastByte == '.' || x.Suffix&edgeFile != 0 || n >= 200 && n <= 512 ||
		n >= 6 && (fx.Raw&fielddecision.ClassicalMarkup != 0 || mayHaveRuntimeFactory(st.RawByteMask, n))
}

func (w *HTTPRegionWorkspace) admitWord(out ragel.RegionOutput, d *fieldProjectionDemand) bool {
	i := out.Index()
	m := &w.views.fields[i]
	if d.step.RawShape || m.identifier || m.component != httpValueOnly || m.filename || m.fileContent ||
		m.nameBinding == 0 || m.nameBinding.affectsValue() || m.nameUses&useDirective != 0 {
		return false
	}
	x, ok := out.Edges(wordEdges)
	if !ok || out.Length(ragel.TrackDecoded) != 0 || out.Length(ragel.TrackBase64) != 0 {
		return false
	}
	var stats ragel.StreamStats
	st := out.Statistics().Read(&stats)
	if st == nil || st.HasDecoded || st.URLEncBytes != 0 || st.Backslashes != 0 || st.BytesTotal < 5 || st.BytesTotal > 4096 {
		return false
	}
	if w.ranker != nil && w.ranker.mayExceedZeroSignalBand0(st) {
		// A complete parameter word of width >= 5 cannot be the
		// one-byte, JSON, header, cookie or tag exception. Once the
		// ranker requires the vector, sparse admission is closed.
		d.step.Stage = fielddecision.FieldProject
		return false
	}
	if !(w.context.securityReport.active || w.context.telemetry.active) &&
		(w.forceAllLamps || w.budget.fold.original != nil || w.context.settings.observe(i) || m.textPair || w.context.xml || m.residual) {
		return false
	}
	if wordNeedsStructure(st, x, w.postCache.effects) || wordNeedsTransfer(st, x) {
		return false
	}
	d.shape, d.fit = DimAlphaIdentPurity+1, .22
	if st.Digits == 0 && st.Symbols == 0 {
		d.fit = 1
	}
	return true
}

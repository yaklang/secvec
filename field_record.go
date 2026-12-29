package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	decision "github.com/yaklang/secvec/internal/fielddecision"
)

// These classes and their policy meaning belong to SecVec. The scanner
// resolves both the first applicable window and the outer field anchors.
var recordWords = func() *ragel.LexicalPlan {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
	untilQuote := ragel.BuildByteSetMask("\"")
	for i := range untilQuote {
		untilQuote[i] = ^untilQuote[i]
	}
	terms := []ragel.Word{}
	add := func(role decision.RecordClass, match ragel.WordMatch, spellings ...string) {
		for _, s := range spellings {
			terms = append(terms, ragel.Word{ID: ragel.WordID(len(terms) + 1), Text: s, Class: ragel.Class(role), Match: match, FoldASCII: true})
		}
	}
	add(decision.TokenPrefix, ragel.WordPrefix, "gasv")
	add(decision.QuotedToken, ragel.WordContains, `"gasv`)
	add(decision.BinaryPrefix, ragel.WordPrefix, "\x80\x04\x95")
	add(decision.TextPrefix, ragel.WordPrefix, "\xc2\x80\x04\xc2\x95")
	add(decision.FormatName, ragel.WordContains, "pickle")
	add(decision.ReduceName, ragel.WordContains, "reduce")
	add(decision.VersionName, ragel.WordContains, "hessian 1.0")
	add(decision.ContainerName, ragel.WordContains, "java.util.priorityqueue", "java.util.hashmap")
	add(decision.ObjectStart, ragel.WordPrefix, "{")
	add(decision.ObjectEnd, ragel.WordSuffix, "}")
	add(decision.ObjectType, ragel.WordContains, `o:8:\"stdclass\"`)
	add(decision.CommandKey, ragel.WordContains, `\"cmd\"`, `\\\"cmd\\\"`)
	add(decision.IDWord, ragel.WordContains, "id")
	add(decision.HexStream, ragel.WordPrefix, "ywnlzdawwdu")
	p, err := ragel.CompileLexicalPlan(terms,
		ragel.WordRun{Head: terms[0].ID, Alphabet: ragel.BuildByteSetMask(alphabet)},
		ragel.WordRun{Head: terms[1].ID, Alphabet: untilQuote})
	if err != nil {
		panic(err)
	}
	return p
}()

const recordWindow = 512

var recordOctets = func() *ragel.OctetPlan {
	terms := compileTermGroups([][]string{
		{"cos\nsystem\n", "cposix\nsystem\n", "csubprocess\n", "c__builtin__\n", "cbuiltins\n"},
		{"r.", "b."}, {"\x8c"}, {"\x93"}, {"system", "eval", "popen"}, {"os.system"}, {"\n"},
	})
	p, err := ragel.CompileOctetPlan(ragel.OctetSpec{
		Decoder: byteStringPlan, Terms: terms.LiteralMask, Window: recordWindow, Repeat: "\\",
		Head: []ragel.OctetClass{
			{Offset: 0, Bytes: "\n", Class: ragel.Class(decision.StartsWithLine)},
			{Offset: 0, Bytes: "\x93", Class: ragel.Class(decision.StartsWithLong)},
			{Offset: 0, Bytes: "\x80", Class: ragel.Class(decision.StartsWithFrame)},
			{Offset: 1, Bytes: "\x01\x02\x03\x04\x05", Class: ragel.Class(decision.VersionByte)},
		},
	})
	if err != nil {
		panic(err)
	}
	return p
}()

var recordSelection = (ragel.OctetGate{
	Min: 6, Max: maxProofBytes, Required: "\\.", ExcludeFirst: ".",
	Alternatives: []string{"system", "popen", "eval", "subproc", "builtin"},
}).Compile(recordOctets)

func registerRecordFacts(b *ragel.Builder) {
	b.ObserveLexicon(recordWords)
	b.ObserveOctetSelection(recordSelection)
}

// These ranges refer only to independent transfer tokens, not the
// surrounding field. They select a decoding job, never a label.
type recordProjection struct {
	verdict decision.RecordVerdict
	token   recordTokenSpan
	width   int
}
type recordTokenSpan struct {
	start, end int
	nested     bool
}

func projectRecord(f ragel.LexicalFacts, off, n int, view ragel.OctetFacts, layer int) recordProjection {
	r := decision.Record{Known: true, Classes: decision.RecordClass(f.Classes), Length: n,
		Octets: decision.OctetClass(view.Bits[0] | uint64(view.Head)), OctetLength: view.Width, Layer: uint8(layer)}
	p := recordProjection{width: n, verdict: decision.RecordDecision(r, false, false)}
	if p.verdict != decision.NoRecord && p.verdict != decision.NestedObject {
		return p
	}
	if v := f.Runs[0]; v.Start == off && v.End-off >= 16 && v.End <= off+n {
		p.token = recordTokenSpan{end: v.End - off}
	} else if v := f.Runs[1]; v.Stopped && v.Start > off && v.End < off+n && v.End-v.Start >= 17 &&
		r.Classes&(decision.ObjectStart|decision.ObjectEnd) == decision.ObjectStart|decision.ObjectEnd {
		p.token = recordTokenSpan{start: v.Start + 1 - off, end: v.End - off, nested: true}
	}
	return p
}

// This sink receives only immutable output. It keeps no references to
// the scanning lane. The enclosing protocol owns field identity.
func committedRecord(out ragel.RegionOutput, tr ragel.TrackKind) recordProjection {
	trim, ok := out.Facts().Envelope(tr)
	if !ok || trim.TrimLen < 6 || trim.TrimLen > maxProofBytes {
		return recordProjection{}
	}
	src := out.Literals(tr)
	lex, ok := src.Lexical(recordWords)
	if !ok {
		return recordProjection{}
	}
	oct, layer, ok := src.Octets(recordOctets)
	if !ok {
		return recordProjection{}
	}
	return projectRecord(lex, trim.LeadWS, trim.TrimLen, oct, layer)
}

// Independent scalar inputs and private transforms have no region
// receiver. Recover their exact projection with the same declaration,
// without taking a negative from the parent field.
func (f literalEvidence) independentRecord(b []byte, m *[4]uint64) recordProjection {
	n := len(b)
	if n == 0 {
		return recordProjection{}
	}
	var mask [4]uint64
	noMask := m == nil
	var lex ragel.LexicalFacts
	known := false
	if f.size == n && m != nil {
		lex, known = f.source.Lexical(recordWords)
	}
	if !known {
		if noMask {
			lex = recordWords.ReadWithMask(b, &mask)
			m = &mask
		} else {
			lex = recordWords.Read(b)
		}
	}
	var layer int
	var out ragel.OctetFacts
	if b[0] != '.' && maskHas(m, '.') && maskHas(m, '\\') && (noMask || recordEscapeAlphabet(m)) {
		var first [recordWindow]byte
		v, summary := f.octets.recordWindow(b, first[:], false)
		layer, out = 1, summary
		if summary.Repeat {
			var next [recordWindow]byte
			_, out = f.octets.recordWindow(v, next[:], true)
			layer = 2
		}
	}
	return projectRecord(lex, 0, n, out, layer)
}

func recordEscapeAlphabet(m *[4]uint64) bool {
	low := m[1] | ((m[1] & 0x07fffffe) << 32)
	return low&systemLettersMask == systemLettersMask ||
		low&popenLettersMask == popenLettersMask || low&evalLettersMask == evalLettersMask ||
		low&subprocLettersMask == subprocLettersMask || low&builtinLettersMask == builtinLettersMask
}

func (f literalEvidence) recordLabel(b []byte, m *[4]uint64) string {
	var p recordProjection
	if f.record != nil && f.record.width == len(b) && f.record.verdict != decision.Unobserved {
		p = *f.record
	} else {
		p = f.independentRecord(b, m)
	}
	if t := p.token; t.end != 0 {
		// This is a case-sensitive inner transfer. The folded field
		// contributes coordinates only, never the transfer verdict.
		_, _, confirmed := peelCleanBase64Deser(b[t.start:t.end])
		return p.verdict.ConfirmToken(t.nested, confirmed).Label()
	}
	return p.verdict.Label()
}

// attachLayerRecord binds the exact borrowed spelling before trimming.
// Only provenance and transform results leave this scheduling adapter.
// A normalized track can serve a different spelling only if every
// relevant observation is insensitive to the difference.
func (v *fieldProjections) attachLayerRecord(f *literalEvidence, sc *ragel.Scratch, data []byte, mask *[4]uint64, form bool) {
	if v == nil || v.records == nil || len(data) == 0 {
		return
	}
	if sc != nil && sc.Stats.NormLen == len(data) && v.records[1].verdict != decision.Unobserved {
		src := sc.NormBytes()
		if len(src) == len(data) && &src[0] == &data[0] {
			f.record = &v.records[1]
			return
		}
		if !maskHas(mask, '\\') || !maskHas(mask, '.') || !recordEscapeAlphabet(mask) {
			if _, aligned := f.source.Lexical(recordWords); aligned {
				f.record = &v.records[1]
				return
			}
		}
	}
	i := 0
	if form {
		i = 1
	}
	for _, k := range [...]int{i, 1 - i, i + 2, 3 - i} {
		var view *ragel.PercentProjection
		if k < 2 {
			view = &v.lane[k]
		} else {
			view = &v.kept[k-2]
		}
		if !view.CoversLexicon(recordWords, data) {
			continue
		}
		if v.layerDone&(1<<k) == 0 {
			var scratch [recordWindow * 2]byte
			facts, ok := view.ProjectLayer(recordWords, data, recordSelection, scratch[:])
			if !ok {
				return
			}
			v.layerRecords[k] = projectRecord(facts.Lexical, facts.Start, facts.End-facts.Start, facts.Octets, int(facts.Layers))
			v.layerDone |= 1 << k
		}
		f.record = &v.layerRecords[k]
		return
	}
}

// A successful fold has already observed the substituted spelling,
// including its alphabet. The scalar consumers share that exact view.
func proveFoldedLayer(fold *ragel.FoldReader, b []byte) scalarProof {
	var scratch [2 * recordWindow]byte
	layer, mask, ok := fold.ProjectLayer(recordWords, recordSelection, scratch[:])
	if !ok {
		panic("secvec: missing complete fold projection")
	}
	mask[1] = mask[1]&^0x07fffffe | (mask[1]&0x07fffffe)<<32
	r := projectRecord(layer.Lexical, layer.Start, layer.End-layer.Start, layer.Octets, int(layer.Layers))
	return (literalEvidence{record: &r, size: len(b)}).proveScalarCore(b, &mask, nil, nil, nil, false, nil)
}

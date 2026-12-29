package vecplan

import "github.com/yaklang/minirehs/ragel"

// RecordKind identifies a confirmed structural witness. A prefix or a
// member of a dictionary on its own is not a classification.
type RecordKind uint8

const (
	NoRecord RecordKind = iota
	JavaRecord
	CLRRecord
	PythonRecord
	RubyRecord
	ArchiveRecord
	CountedRecord
)
const (
	binaryJava = 1 << iota
	binaryCLR
	binaryState
	binaryPython
	textPython
	binaryRuby
	moduleRuby
	binaryClass
	binaryMap
	binaryLayout
	binaryVersioned
)
const (
	lexJava = iota
	lexURL
	lexMap
	lexCLR
	lexRuby
	lexRubyField
	lexFactory
	lexReduce
	lexClass
	lexReference
	lexNamespace
	lexRPC
	lexRPCType
)
const (
	shapeGlobal = 1 << iota
	shapeAllowed
	shapeModule
	shapeObject
	shapeHexCode
	shapeHexClass
)

func encodedRecords() *ragel.RadixRecords {
	var words []ragel.LiteralBit
	add := func(k int, terms ...string) {
		for _, term := range terms {
			words = append(words, ragel.LiteralBit{Bit: k, Text: term})
		}
	}
	add(lexJava, JavaStreamNames()...)
	add(lexURL, "java.net.url")
	add(lexMap, "java.util.hashmap", "java.util.hashtable", "java.util.hashset")
	add(lexCLR, CLRStreamNames()...)
	add(lexRuby, RubyLoadNames()...)
	add(lexRubyField, RubyLoadKeys()...)
	add(lexFactory, EncodedClassNames()...)
	add(lexNamespace, "com.", "org.", "java.", "javax.", "jakarta.", "sun.")
	add(lexRPC, "hessian")
	add(lexRPCType, "gadget")
	add(lexReduce, "R", "\x81", "\x92")
	add(lexClass, "gem::")
	add(lexReference, "os\nsystem", "posix\nsystem", "subprocess", "builtins", "__builtin__")
	terms, err := ragel.CompileLiteralMask(words)
	if err != nil {
		panic(err)
	}
	const search = "(?s:.*)"
	const id = "[a-zA-Z0-9_.$]+\\r*\\n"
	forms, err := ragel.CompileASCIIClassifier([]string{
		search + "[ci]" + id + id,
		search + "[ci](?:datetime|decimal|uuid|collections|_codecs|pathlib)\\r*\\n" + id,
		"..m.[A-Z][A-Za-z0-9_:]+",
		search + "[ouUCe]:(?:\\x08ERB|.Gem::)",
		"(?s:.*[^A-Fa-f0-9])?[Aa][Cc][ \\t]*[Ee][Dd][ \\t]*00[ \\t]*05[ \\t]*7[0-9A-Ea-e]",
		"(?s:.*[^A-Fa-f0-9])?[Aa][Cc][ \\t]*[Ee][Dd][ \\t]*00[ \\t]*05[ \\t]*sr....",
	}, 1024)
	if err != nil {
		panic(err)
	}
	code, err := ragel.CompileBinaryLexicon(ragel.BinarySpec{Layout: objectLayout(), Operands: stackOperands(), Terms: terms, Forms: forms, Prefixes: [][]string{
		{"\xac", "\xed", "\x00", "\x05", "pqrstuvwxyz{|}~"},
		{"\x00", "\x01", "\x00", "\x00", "\x00", "\xff", "\xff", "\xff", "\xff", "\x01"},
		{"\xff", "\x01", "\x0f\x16"},
		{"\x80", "\x01\x02\x03\x04\x05"},
		{"ci("},
		{"\x04", "\x08", "ouUCemM{[\"i:ITF0"},
		{"\x04", "\x08", "m"},
		{"c", "\x00\x01\x02", "\x00\x0c"},
		{"M", "t", "\x00"},
		{"\xac", "\xed", "\x00", "\x05"},
		{"H", "\x02", "\x00"},
	}})
	if err != nil {
		panic(err)
	}
	d := &ragel.RadixRecords{AliasFrom: ' ', AliasTo: '+', StopPair: '-', Direct: 0x3fffff, MaxDirect: 16384, Views: 1<<spellingSource | 1<<spellingPercent | 1<<spellingSingle | 1<<spellingDouble, Records: 3, MaxEncoded: 5462, MaxExpanded: 8192, Gzip: true, Zlib: true, Decode: code}
	d.Widths = [64]uint8{24, 0, 0, 7, 6, 5, 4, 3}
	for _, c := range []byte(" \r\n\t") {
		d.Ignore[c>>6] |= 1 << (c & 63)
	}
	return d
}

func classifyBinary(f ragel.BinaryFacts, outer bool) RecordKind {
	if f.Bytes < 6 {
		return NoRecord
	}
	m := f.Terms[0]
	has := func(bit int) bool { return m&(1<<bit) != 0 }
	if f.Prefix&(binaryClass|binaryMap|binaryVersioned) != 0 && (has(lexNamespace) && (has(lexJava) || has(lexMap)) || has(lexRPC) && has(lexRPCType)) {
		return JavaRecord
	}
	if f.Prefix&binaryJava != 0 && (has(lexJava) || has(lexURL) && has(lexMap)) {
		return JavaRecord
	}
	if f.Prefix&binaryPython != 0 {
		if f.Forms&shapeGlobal != 0 && f.Forms&shapeAllowed == 0 || f.Operands.Other || !f.Operands.Matched && f.Operands.BeforeEnd[0]&(1<<lexReference) != 0 {
			return PythonRecord
		}
	}
	if f.Prefix&textPython != 0 && f.Forms&shapeGlobal != 0 && f.Forms&shapeAllowed == 0 && has(lexReduce) {
		return PythonRecord
	}
	if f.Prefix&binaryRuby != 0 && (has(lexRuby) || f.Prefix&moduleRuby != 0 && f.Forms&shapeModule != 0 && f.Bytes <= 130 || f.Forms&shapeObject != 0 && (!has(lexClass) || has(lexRubyField))) {
		return RubyRecord
	}
	if f.Prefix&binaryCLR != 0 && f.Bytes >= 18 || f.Prefix&binaryState != 0 && has(lexCLR) {
		return CLRRecord
	}
	if !outer && f.Forms&(shapeHexCode|shapeHexClass) != 0 {
		return JavaRecord
	}
	if outer && has(lexFactory) {
		return JavaRecord
	}
	return NoRecord
}

// EncodedRecord inspects only completed observations on the requested
// spelling. No counts or terms can be borrowed across two records.
func EncodedRecord(a ragel.FlowActions, tr ragel.TrackKind, percent bool) (RecordKind, bool) {
	view := spellingSource
	if percent {
		view = spellingPercent
	}
	r, count, ok := a.RecordEvidence(tr, view, 0)
	if !ok {
		return NoRecord, false
	}
	for i := 0; i < count; i++ {
		if i != 0 {
			r, _, ok = a.RecordEvidence(tr, view, i)
			if !ok {
				return NoRecord, false
			}
		}
		if k, ready := classifyRecord(r); !ready || k != NoRecord {
			return k, ready
		}
		if other, active := a.AlternateRecord(tr, view, i); active {
			if k, ready := classifyRecord(other); !ready || k != NoRecord {
				return k, ready
			}
		}
	}
	return NoRecord, true
}

func classifyRecord(r ragel.RadixRecord) (RecordKind, bool) {
	if r.Symbols < 10 {
		return NoRecord, true
	}
	if x := classifyBinary(r.Decoded, true); x != NoRecord {
		return x, true
	}
	if x := classifyBinary(r.Expanded, false); x != NoRecord {
		return x, true
	}
	// This model scores a declared prefix, even for a partially
	// inflated record. An exhausted execution budget, unlike reaching
	// the end of the prefix, cannot prove a negative.
	if r.Status&ragel.Overflow != 0 {
		return NoRecord, false
	}
	return NoRecord, true
}

// The same reference must supply both identifiers. No token lookup on
// arbitrary serialized string contents can establish a reference.
func stackOperands() *ragel.OperandSpec {
	return &ragel.OperandSpec{
		Prefix: binaryPython, Alphabet: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.",
		Pairs: [][2]string{
			{"datetime", "datetime"}, {"datetime", "date"}, {"datetime", "time"}, {"datetime", "timedelta"}, {"datetime", "timezone"},
			{"decimal", "Decimal"}, {"uuid", "UUID"}, {"collections", "OrderedDict"}, {"collections", "deque"}, {"collections", "Counter"},
			{"collections", "defaultdict"}, {"_codecs", "encode"}, {"pathlib", "PosixPath"}, {"pathlib", "PurePosixPath"},
			{"pathlib", "WindowsPath"}, {"pathlib", "PureWindowsPath"}, {"pathlib", "Path"}, {"pathlib", "PurePath"},
		},
		Codes: []ragel.OperandCode{
			{Bytes: "\x95", Kind: ragel.OperandSkip, Width: 8},
			{Bytes: "G", Kind: ragel.OperandClear, Width: 8},
			{Bytes: "J\x84", Kind: ragel.OperandClear, Width: 4},
			{Bytes: "M\x83", Kind: ragel.OperandClear, Width: 2},
			{Bytes: "K\x82", Kind: ragel.OperandClear, Width: 1},
			{Bytes: "}])\x85\x86\x87", Kind: ragel.OperandClear},
			{Bytes: "U\x8c", Kind: ragel.OperandString, Width: 1},
			{Bytes: "XT", Kind: ragel.OperandString, Width: 4},
			{Bytes: "C\x8a", Kind: ragel.OperandBlock, Width: 1},
			{Bytes: "B\x8b", Kind: ragel.OperandBlock, Width: 4},
			{Bytes: "\x8d\x8e\x96", Kind: ragel.OperandBlock, Width: 8},
			{Bytes: "r", Kind: ragel.OperandSave, Width: 4}, {Bytes: "q", Kind: ragel.OperandSave, Width: 1},
			{Bytes: "j", Kind: ragel.OperandLoad, Width: 4}, {Bytes: "h", Kind: ragel.OperandLoad, Width: 1},
			{Bytes: "\x94", Kind: ragel.OperandNext},
			{Bytes: "\x93", Kind: ragel.OperandPair},
			{Bytes: "Rob\x81\x92", Kind: ragel.OperandInvoke}, {Bytes: ".", Kind: ragel.OperandStop},
		},
	}
}

func DirectRecord(a ragel.FlowActions, tr ragel.TrackKind, percent bool) (RecordKind, bool) {
	view := spellingSource
	if percent {
		view = spellingPercent
	}
	return classifyDirect(a, tr, view)
}

func classifyDirect(a ragel.FlowActions, tr ragel.TrackKind, view int) (RecordKind, bool) {
	r, present, known := a.DirectRecord(tr, view)
	if !known || !present {
		return NoRecord, known
	}
	if x := classifyBinary(r.Expanded, false); x != NoRecord {
		return x, true
	}
	if x := classifyBinary(r.Decoded, false); x != NoRecord {
		return x, true
	}
	return NoRecord, r.Status&ragel.Overflow == 0
}

func octetSeries(lex *ragel.BinaryLexicon) *ragel.OctetSeries {
	tail, e := ragel.CompileASCIIClassifier([]string{"(?s:sr....)"}, 16)
	if e != nil {
		panic(e)
	}
	return &ragel.OctetSeries{Prefix: "\xac\xed\x00\x05", Spaces: [4]uint64{1<<' ' | 1<<'\t'}, Search: 1024, Limit: 256, Views: 1<<spellingSource | 1<<spellingSingle | 1<<spellingDouble, Lexicon: lex, Tail: tail}
}

func (c ContainerFacts) OctetRecord(a ragel.FlowActions, tr ragel.TrackKind, trim *ragel.TrackTrimStats) (RecordKind, bool) {
	if c.has(conLatinHeader) {
		return JavaRecord, true
	}
	if !c.hex {
		return NoRecord, false
	}
	row, known := a.Octets(tr, spellingSource)
	if !known {
		return NoRecord, false
	}
	f := row.Decoded
	if f.Bytes == 4 {
		n := row.End - row.Start
		if row.Tail != 0 || trim.TrimLen == n || trim.TrimLen <= n+2 && trim.FirstByte == '"' && trim.LastByte == '"' {
			return JavaRecord, true
		}
	}
	if f.Prefix&binaryJava != 0 && (row.Gaps || classifyBinary(f, false) == JavaRecord || !completeObject(f)) {
		return JavaRecord, true
	}
	return NoRecord, true
}

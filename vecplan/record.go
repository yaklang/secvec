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
	binaryProxy
	binaryOpaque
	aggregateRuby
	referenceRuby
	symbolRuby
	namedRuby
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
	lexRPCBinding
	lexLoadLibrary
	lexInvokeWord
	lexInlineName
	lexReferenceCode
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
	add(lexRPCBinding, TypeNames()...)
	add(lexRPCBinding, EndpointNames()...)
	add(lexLoadLibrary, "os", "posix", "nt", "subprocess", "builtins", "__builtin__", "importlib", "commands", "pty", "marshal", "codecs")
	add(lexInvokeWord, "system", "popen", "eval", "exec", "subprocess")
	add(lexInlineName, "os.system", "posix.system", "subprocess.popen", "builtins.eval")
	add(lexReferenceCode, "\x82", "\x83", "\x84")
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
	code, err := ragel.CompileBinaryLexicon(ragel.BinarySpec{Layout: objectLayout(), Alternatives: []ragel.BinaryFrame{
		{Prefix: symbolRuby, Nodes: []ragel.FrameNode{{Op: ragel.FrameBlob, Width: 1, Bias: 5, Min: 1, Max: 122}}},
	}, Operands: stackOperands(), Terms: terms, Forms: forms, Prefixes: [][]string{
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
		{"\xac", "\xed", "\x00", "\x05", "suv~", "}"},
		{"\xac", "\xed", "\x00", "\x05", "qrwxyz{|}"},
		{"\x04", "\x08", "mM{[I"},
		{"\x04", "\x08", "ouUCe", ";"},
		{"\x04", "\x08", "ouUCe", ":"},
		{"\x04", "\x08", "ouUCe", ":", "", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"},
	}})
	if err != nil {
		panic(err)
	}
	end, err := ragel.CompileASCIIClassifier([]string{"=*[.][.][.]", "=*[\\x00- ]*[a-zA-Z0-9]"}, 24)
	if err != nil {
		panic(err)
	}
	// The shortest signatures can also occur at an internal alphabet
	// transition in a single token. Only this family needs the mixed-run
	// exclusion. Longer, explicit heads retain their own semantics.
	inside := &ragel.RecordInterior{
		Heads: 1 << 7, Window: 24,
		Alphabet: ragel.BuildByteSetMask("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789/_+-"),
		End:      ragel.BuildByteSetMask("+/_-"), Unique: ragel.BuildByteSetMask("/"),
		Require: [3][4]uint64{ragel.BuildByteSetMask("ABCDEFGHIJKLMNOPQRSTUVWXYZ"), ragel.BuildByteSetMask("abcdefghijklmnopqrstuvwxyz"), ragel.BuildByteSetMask("0123456789")},
	}
	boundary := &ragel.RecordBoundary{Interior: inside, Before: ragel.BuildByteSetMask("<>("), After: ragel.BuildByteSetMask("<>)"), Tail: end}
	d := &ragel.RadixRecords{Boundary: boundary, AliasFrom: ' ', AliasTo: '+', StopPair: '-', Direct: 0x3fffff, MaxDirect: 16384, Views: 1<<spellingSource | 1<<spellingPercent | 1<<spellingSingle | 1<<spellingDouble, Records: 3, MaxEncoded: 5462, MaxExpanded: 8192, Gzip: true, Zlib: true, Decode: code}
	d.Widths = [64]uint8{24, 0, 0, 7, 6, 5, 4, 3}
	for _, c := range []byte(" \r\n\t") {
		d.Ignore[c>>6] |= 1 << (c & 63)
	}
	return d
}

// EncodedRecord retains the original coarse projection for callers that
// consume only the presence of a confirmed structural indication.
func EncodedRecord(a ragel.FlowActions, tr ragel.TrackKind, percent bool) (RecordKind, bool) {
	x, ok := EncodedEvidence(a, tr, percent)
	return x.kind(), ok
}

func stackOperands() *ragel.OperandSpec {
	return &ragel.OperandSpec{
		Prefix: binaryPython, CaptureUnbound: true, Alphabet: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.",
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
	x, ok := DirectEvidence(a, tr, percent)
	return x.kind(), ok
}

func octetSeries(lex *ragel.BinaryLexicon) *ragel.OctetSeries {
	tail, e := ragel.CompileASCIIClassifier([]string{"(?s:sr....)"}, 16)
	if e != nil {
		panic(e)
	}
	return &ragel.OctetSeries{Prefix: "\xac\xed\x00\x05", Spaces: [4]uint64{1<<' ' | 1<<'\t'}, Search: 1024, Limit: 256, Views: 1<<spellingSource | 1<<spellingSingle | 1<<spellingDouble, Lexicon: lex, Tail: tail}
}

func (c ContainerFacts) OctetRecord(a ragel.FlowActions, tr ragel.TrackKind, trim *ragel.TrackTrimStats) (RecordKind, bool) {
	x, ok := c.OctetEvidence(a, tr, trim)
	return x.kind(), ok
}

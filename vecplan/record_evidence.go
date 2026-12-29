package vecplan

import "github.com/yaklang/minirehs/ragel"

// RecordFormats tracks independent positive format observations. Recognizing
// an envelope does not prove that its contents are safe or executable.
type RecordFormats uint16

const (
	NativeObject RecordFormats = 1 << iota
	RPCObject
	TypedObject
	MarkupObject
	CountedObject
	ArchiveObject
	StackObject
	FrameworkObject
	MarshalObject
)

type RecordCondition uint8

const (
	AbsentRecord RecordCondition = iota
	BrokenRecord
	OpaqueRecord
	CompleteRecord
	ActiveRecord
)

// RecordEvidence never carries the source or a decoded payload. Codec and
// Encoded belong only to the matching record, not to its enclosing field.
type RecordEvidence struct {
	Formats   RecordFormats
	Condition RecordCondition
	Rule      string
	Codec     ragel.RecordCodec
	Encoded   bool
}

func (q *RecordEvidence) Add(x RecordEvidence) {
	if x.Condition == AbsentRecord || q.Condition == ActiveRecord {
		return
	}
	formats := q.Formats | x.Formats
	// Broken and opaque records veto proof of completeness.
	if x.Condition == ActiveRecord || q.Condition == AbsentRecord || x.Condition < q.Condition {
		*q = x
	}
	q.Formats = formats
}

func (q RecordEvidence) kind() RecordKind {
	if q.Condition != ActiveRecord {
		return NoRecord
	}
	switch {
	case q.Formats&ArchiveObject != 0:
		return ArchiveRecord
	case q.Formats&CountedObject != 0:
		return CountedRecord
	case q.Formats&FrameworkObject != 0:
		return CLRRecord
	case q.Formats&MarshalObject != 0:
		return RubyRecord
	case q.Formats&StackObject != 0:
		return PythonRecord
	default:
		return JavaRecord
	}
}
func recordProof(form RecordFormats, rule string) RecordEvidence {
	return RecordEvidence{Formats: form, Condition: ActiveRecord, Rule: rule}
}
func recordStatus(form RecordFormats, state RecordCondition) RecordEvidence {
	return RecordEvidence{Formats: form, Condition: state}
}

func binaryEvidence(f ragel.BinaryFacts, envelope bool) RecordEvidence {
	if f.Bytes < 6 {
		return RecordEvidence{}
	}
	m := f.Terms[0]
	has := func(i int) bool { return m&(1<<i) != 0 }
	switch {
	case f.Prefix&binaryJava != 0:
		switch {
		case has(lexJava) || has(lexURL) && has(lexMap):
			return recordProof(NativeObject, "java_gadget_serialization_stream")
		case completeObject(f):
			return recordStatus(NativeObject, CompleteRecord)
		case f.Prefix&(binaryProxy|binaryOpaque) != 0 || f.Layout.End != 0 && f.Layout.Status == 0:
			return recordStatus(NativeObject, OpaqueRecord)
		default:
			return recordStatus(NativeObject, BrokenRecord)
		}
	case f.Prefix&binaryPython != 0:
		if f.Operands.Unbound && f.Operands.BeforeUnbound[0]&(1<<lexLoadLibrary) != 0 || f.Forms&shapeGlobal != 0 && f.Forms&shapeAllowed == 0 || f.Operands.Other || !f.Operands.Matched && f.Operands.BeforeEnd[0]&(1<<lexReference) != 0 {
			return recordProof(StackObject, "python_pickle_gadget_bytecode")
		}
		if f.Operands.End && f.Operands.Status == 0 && f.Operands.Matched {
			return recordStatus(StackObject, CompleteRecord)
		}
	case f.Prefix&(binaryClass|binaryMap|binaryVersioned) != 0:
		if has(lexNamespace) && (has(lexJava) || has(lexMap) || has(lexRPCBinding)) || has(lexRPC) && has(lexRPCType) {
			return recordProof(RPCObject, "java_hessian_gadget_rpc")
		}
	case f.Prefix&textPython != 0 && f.Forms&shapeGlobal != 0 && f.Forms&shapeAllowed == 0 && has(lexReduce):
		return recordProof(StackObject, "python_pickle_v0_gadget")
	case f.Prefix&binaryRuby != 0:
		// A record version plus a word in a scalar string is not an
		// object. A named object must commit a bounded symbol prefix.
		status := CompleteRecord
		switch {
		case f.Prefix&aggregateRuby != 0:
		case f.Prefix&referenceRuby != 0 && f.Bytes >= 7:
		case f.Prefix&namedRuby != 0 && f.Layout.Size > 0 && f.Bytes >= max(7, 5+int(min(f.Layout.Size, 8))):
			if f.Layout.End == 0 || f.Layout.End == f.Bytes {
				status = BrokenRecord
			}
		default:
			return RecordEvidence{}
		}
		if has(lexRuby) || f.Prefix&moduleRuby != 0 && f.Forms&shapeModule != 0 && f.Bytes <= 130 || f.Forms&shapeObject != 0 && (!has(lexClass) || has(lexRubyField)) {
			return recordProof(MarshalObject, "ruby_marshal_gadget_stream")
		}
		return recordStatus(MarshalObject, status)
	case f.Prefix&binaryCLR != 0 && f.Bytes >= 18:
		return recordProof(FrameworkObject, "dotnet_binary_formatter_gadget")
	case f.Prefix&binaryState != 0 && has(lexCLR):
		return recordProof(FrameworkObject, "dotnet_viewstate_losformatter_gadget")
	}
	if !envelope && f.Forms&(shapeHexCode|shapeHexClass) != 0 {
		return recordProof(NativeObject, "java_hex_serialization_stream")
	}
	if envelope && has(lexFactory) {
		return recordProof(TypedObject, "java_invokertransformer_gadget")
	}
	return RecordEvidence{}
}

func radixEvidence(r ragel.RadixRecord, encoded bool) (RecordEvidence, bool) {
	if encoded && r.Symbols < 10 {
		return RecordEvidence{}, true
	}
	x := binaryEvidence(r.Decoded, encoded)
	if x.Condition == AbsentRecord && r.Expanded.Bytes != 0 {
		x = binaryEvidence(r.Expanded, false)
		x.Codec = r.Codec
	}
	if encoded && x.Condition != AbsentRecord && x.Condition != ActiveRecord {
		switch {
		case r.Tail&1 != 0:
			x.Condition = BrokenRecord
		case x.Condition == CompleteRecord && (r.Before || r.After):
			x.Condition = OpaqueRecord
		case x.Condition == CompleteRecord && r.Tail&2 != 0:
			x.Condition = BrokenRecord
		}
	}
	x.Encoded = encoded
	return x, x.Condition == ActiveRecord || r.Status&ragel.Overflow == 0
}

func recordView(percent bool) int {
	if percent {
		return spellingPercent
	}
	return spellingSource
}

// EncodedEvidence reduces fixed-size summaries, never decoded symbols.
// Repaired and literal spellings have independent object state.
func EncodedEvidence(a ragel.FlowActions, tr ragel.TrackKind, percent bool) (RecordEvidence, bool) {
	view := recordView(percent)
	r, n, ok := a.RecordEvidence(tr, view, 0)
	if !ok {
		return RecordEvidence{}, false
	}
	var out RecordEvidence
	for i := 0; i < n; i++ {
		if i > 0 {
			r, _, ok = a.RecordEvidence(tr, view, i)
			if !ok {
				return out, false
			}
		}
		x, ready := radixEvidence(r, true)
		out.Add(x)
		if !ready || out.Condition == ActiveRecord {
			return out, ready
		}
		if other, available := a.AlternateRecord(tr, view, i); available {
			x, ready = radixEvidence(other, true)
			out.Add(x)
			if !ready || out.Condition == ActiveRecord {
				return out, ready
			}
		}
	}
	return out, true
}

func DirectEvidence(a ragel.FlowActions, tr ragel.TrackKind, percent bool) (RecordEvidence, bool) {
	return directEvidence(a, tr, recordView(percent))
}

func directEvidence(a ragel.FlowActions, tr ragel.TrackKind, view int) (RecordEvidence, bool) {
	// Text framing is observed on the same spelling without requiring
	// a two-byte binary prefix or a second pass through a decoder.
	f, ok := a.Language(tr, view)
	if !ok {
		return RecordEvidence{}, false
	}
	if sourceCall(f) {
		return recordProof(StackObject, "python_pickle_v0_gadget"), true
	}
	r, present, ok := a.DirectRecord(tr, view)
	if !ok || !present {
		return RecordEvidence{}, ok
	}
	return radixEvidence(r, false)
}

func (c ContainerFacts) OctetEvidence(a ragel.FlowActions, tr ragel.TrackKind, trim *ragel.TrackTrimStats) (RecordEvidence, bool) {
	if c.has(conLatinHeader) {
		f, ok := a.Language(tr, spellingSource)
		if !ok {
			return RecordEvidence{}, false
		}
		return nativeRecord(f), true
	}
	if c.has(conExternal) && c.has(conSerial) {
		return recordProof(NativeObject, "java_explicit_deserialize_stream"), true
	}
	if !c.hex {
		return RecordEvidence{}, false
	}
	return octetRecord(a, tr, spellingSource, trim)
}

func nativeRecord(f ragel.LanguageFacts) RecordEvidence {
	if f.Terms[1]&(1<<(detailNativeLibrary-64)) != 0 {
		return recordProof(NativeObject, "java_gadget_serialization_stream")
	}
	return recordProof(NativeObject, "java_latin1_serialization_stream")
}

func octetRecord(a ragel.FlowActions, tr ragel.TrackKind, view int, trim *ragel.TrackTrimStats) (RecordEvidence, bool) {
	row, ok := a.Octets(tr, view)
	if !ok {
		return RecordEvidence{}, false
	}
	f := row.Decoded
	if f.Bytes == 4 {
		n := row.End - row.Start
		if row.Tail != 0 {
			return recordProof(NativeObject, "java_hex_serialization_stream"), true
		}
		if trim != nil && (trim.TrimLen == n || trim.TrimLen <= n+2 && trim.FirstByte == '"' && trim.LastByte == '"') {
			return recordProof(NativeObject, "java_hex_magic_probe"), true
		}
	}
	if f.Prefix&binaryJava != 0 {
		if binaryEvidence(f, false).Condition == ActiveRecord {
			return recordProof(NativeObject, "java_hex_gadget_stream"), true
		}
		if row.Gaps || !completeObject(f) {
			return recordProof(NativeObject, "java_hex_serialization_stream"), true
		}
		return recordStatus(NativeObject, CompleteRecord), true
	}
	return RecordEvidence{}, true
}

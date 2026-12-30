package vecplan

import "github.com/yaklang/minirehs/ragel"

const (
	typeAttributePresent = 1 << 15
	typeElement          = 1 << 16
)

const (
	typeWithClass = 1 << (2 + iota)
	typeQualified
	typeDescriptor
	typeAssembly
	typeTag
	typeAttribute
)

// Each projection joins a type key with the value governed by its
// continuation. A term outside that continuation cannot carry the type.
func textEvidence(f ragel.LanguageFacts, direct bool) RecordEvidence {
	has := func(id int) bool { return f.Terms[id>>6]&(uint64(1)<<(id&63)) != 0 }
	var out RecordEvidence
	if direct && f.Counted.FirstEnd != 0 {
		switch {
		case f.Counted.Unclassified || f.Counted.Signed || f.Counted.Triggered&(1<<conCustom) != 0:
			return recordProof(CountedObject, "php_serialized_pop_gadget")
		case f.Forms&formCountedEscaped != 0 || f.Counted.BodyStatus != 0 && has(detailPHPKey) && has(detailPHPValue):
			return recordProof(CountedObject, "php_serialized_pop_gadget")
		case f.Counted.BodyStatus == 0:
			out.Add(recordStatus(CountedObject, CompleteRecord))
		default:
			out.Add(recordStatus(CountedObject, BrokenRecord))
		}
	}
	trust := CompleteRecord
	if has(detailRestricted) {
		trust = OpaqueRecord
	}
	if f.Forms&formTuple != 0 {
		if has(conTypeNames) || has(conEndpointNames) {
			return recordProof(TypedObject, "jackson_polymorphic_gadget")
		}
		value := trust
		if !f.Has(']') {
			value = BrokenRecord
		}
		out.Add(recordStatus(TypedObject, value))
	}
	if direct && f.After&typeAssembly != 0 {
		if has(conFramework) {
			return recordProof(FrameworkObject, "dotnet_or_java_dollar_type_gadget")
		}
		out.Add(recordStatus(FrameworkObject, trust))
	}
	if direct && f.After&(typeWithClass|typeDescriptor|typeQualified) != 0 {
		switch {
		case f.After&(typeWithClass|typeDescriptor) != 0 || has(conEndpointNames):
			switch {
			case has(conAssembly):
				return recordProof(TypedObject, "dotnet_or_java_dollar_type_gadget")
			case has(detailClass):
				return recordProof(TypedObject, "jackson_at_class_gadget")
			default:
				return recordProof(TypedObject, "fastjson_autotype_gadget")
			}
		case f.Has('}'):
			out.Add(recordStatus(TypedObject, trust))
		default:
			out.Add(recordStatus(TypedObject, BrokenRecord))
		}
	}
	if f.Has('!') {
		switch {
		case has(conRuby):
			if has(detailRubyBinding) {
				return recordProof(MarshalObject, "ruby_yaml_psych_gadget")
			}
			out.Add(recordStatus(MarshalObject, OpaqueRecord))
		case has(detailPHP):
			return recordProof(CountedObject, "yaml_php_object_gadget")
		case has(detailPython):
			if has(detailInvocation) {
				return recordProof(StackObject, "pyyaml_object_gadget")
			}
			out.Add(recordStatus(StackObject, OpaqueRecord))
		case f.After&typeTag != 0:
			return recordProof(MarkupObject, "snakeyaml_constructor_gadget")
		}
	}
	if f.Has('<') {
		switch {
		case has(conJavaRoot) && has(conJavaBinding) && has(conJavaAction):
			if has(conTypeNames) || has(conEndpointNames) || has(detailXMLExec) {
				return recordProof(MarkupObject, "java_xmldecoder_gadget")
			}
			out.Add(recordStatus(MarkupObject, OpaqueRecord))
		case has(detailProxy) && has(detailHandler):
			return recordProof(MarkupObject, "xstream_proxy_handler_gadget")
		case f.After&typeAttribute != 0 && has(detailBean):
			return recordProof(MarkupObject, "spring_xml_bean_gadget")
		case f.After&typeAttribute != 0 && f.After&typeElement == 0:
			return recordProof(MarkupObject, "xstream_class_attr_gadget")
		case !has(detailBean) && f.After&typeAttributePresent != 0 && f.Forms&formAttribute != 0 && f.After&typeElement == 0:
			out.Add(recordStatus(MarkupObject, trust))
		case f.After&typeElement != 0:
			if f.Scoped[0]&(1<<conTypeNames) != 0 || has(conEndpointNames) {
				return recordProof(MarkupObject, "xstream_fqcn_gadget")
			}
			state := trust
			if x := f.Binding; x.Accepted == 0 || x.Closed != x.Accepted || x.Status != 0 {
				state = BrokenRecord
			}
			out.Add(recordStatus(MarkupObject, state))
		}
	}
	if direct {
		if f.Forms&formPrototype != 0 && f.Has(':') || f.Forms&(formCtor|formProperty) == formCtor|formProperty {
			return recordProof(0, "js_prototype_pollution")
		}
		if has(conFactory) && (f.Has('"') || f.Has('{') || f.Has(':') || f.Has('<')) {
			return recordProof(TypedObject, "java_invokertransformer_gadget")
		}
	}
	return out
}

func (c ContainerFacts) TextRecord(a ragel.FlowActions, tr ragel.TrackKind, direct bool) (RecordKind, bool) {
	x, ok := c.TextEvidence(a, tr, direct)
	return x.kind(), ok
}

func sourceCall(f ragel.LanguageFacts) bool {
	return f.Bytes >= 8 && f.Head&headLines != 0 && f.Forms&formStoppedCall != 0 && f.Terms[0]&(1<<conAllowedPair) == 0
}

func (c ContainerFacts) TextEvidence(a ragel.FlowActions, tr ragel.TrackKind, direct bool) (RecordEvidence, bool) {
	src, ok := a.Language(tr, spellingSource)
	if !ok {
		return RecordEvidence{}, false
	}
	out := textEvidence(src, direct)
	if out.Condition == ActiveRecord || !src.Has('\\') {
		return out, true
	}
	// Every escape sequence that can activate single/double escape decoding
	// (\x, \u, \n with '.', or \" with QuoteEscapeRelevant) contains one of
	// these declared 2-byte escape leads verbatim even under double escaping.
	const escLeads = 1<<conEscape | 1<<conEscapeUnicode
	if src.Terms[0]&escLeads == 0 && !(src.Terms[0]&(1<<conBreak) != 0 && src.Has('.')) && !(src.Terms[0]&(1<<conQuote) != 0 && QuoteEscapeRelevant(src.Mask)) {
		return out, true
	}
	f, ok := a.Language(tr, spellingSingle)
	if !ok {
		return out, false
	}
	active := f.Escaped('n') && src.Has('.') || f.Escaped('x') || f.Escaped('X') || f.Escaped('u') || f.Escaped('U') || f.Escaped('"') && QuoteEscapeRelevant(src.Mask)
	view := spellingSingle
	if f.Bytes < src.Bytes && f.Bytes <= 1024 && f.Has('\\') {
		z, ok := a.Language(tr, spellingDouble)
		if !ok {
			return out, false
		}
		if z.Bytes < f.Bytes {
			view = spellingDouble
			f = z
			active = active || src.Forms&formDoubleBinary != 0
		}
	}
	if !active {
		return out, true
	}
	if f.HexRun {
		x, known := octetRecord(a, tr, view, nil)
		if !known {
			return out, false
		}
		if x.Condition == ActiveRecord {
			return x, true
		}
		out.Add(x)
	}
	if binarySpelling(f) {
		b, known := directEvidence(a, tr, view)
		if !known {
			return out, false
		}
		out.Add(b)
		if out.Condition == ActiveRecord {
			return out, true
		}
	}
	if f.Has(0x8c) {
		op := f.Inline.Operands
		indirect := f.Has(0x93) && (op.Other || op.Unbound && op.BeforeUnbound[1]&(1<<(detailModule-64)) != 0)
		embedded := f.Terms[1]&(1<<(detailWrappedStack-64)) != 0 && f.Terms[1]&(1<<(detailLongName-64)) != 0
		if indirect || embedded {
			return recordProof(StackObject, "python_pickle_gadget_bytecode"), true
		}
	}
	// Only committed operands and an executable continuation establish
	// a call. A reference pair on its own is insufficient.
	embedded := f.Ordered&1 != 0
	framed := f.Bytes >= 8 && f.Head&headLines != 0 && (f.Forms&formStoppedCall != 0 || f.FinalForms&formFramedCall != 0)
	if (embedded || framed) && f.Terms[0]&(1<<conAllowedPair) == 0 && f.Has('.') {
		return recordProof(StackObject, "python_pickle_v0_gadget"), true
	}
	if f.Terms[0]&(1<<conLatinHeader) != 0 {
		return nativeRecord(f), true
	}
	out.Add(textEvidence(f, true))
	if out.Condition != ActiveRecord && f.Has('<') && f.Terms[0]&(1<<conComment) != 0 {
		i := spellingSingleXML
		if view == spellingDouble {
			i = spellingDoubleXML
		}
		q, ok := a.Language(tr, i)
		if !ok {
			return out, false
		}
		out.Add(textEvidence(q, true))
	}
	return out, true
}

// ExpressionRecord selects a single committed term stream. Its escape and
// join reductions share the original matcher up to the first divergence.
func (c ContainerFacts) ExpressionRecord(a ragel.FlowActions, tr ragel.TrackKind) (bool, bool) {
	m, leaf := c.terms, spellingJoined
	if !c.has(conOpenExpression) {
		if !c.has(conEncodedOpener) {
			return false, true
		}
		f, ok := a.Language(tr, spellingForm)
		if !ok {
			return false, false
		}
		m, leaf = f.Terms[0], spellingJoinedForm
	}
	const require = 1<<conOpenExpression | 1<<conExpressionChange
	if m&require != require {
		return false, true
	}
	f, ok := a.FoldedTerms(tr, leaf)
	return f.Changed && f.Terms[0]&(1<<conExpressionTerm) != 0, ok
}

// InvokerCommonLetters is the required folded alphabet of an invocation term.
const InvokerCommonLetters = (uint64(1) << ('i' - 64)) | (uint64(1) << ('n' - 64)) | (uint64(1) << ('t' - 64)) |
	(uint64(1) << ('r' - 64)) | (uint64(1) << ('a' - 64)) | (uint64(1) << ('f' - 64)) | (uint64(1) << ('o' - 64)) | (uint64(1) << ('e' - 64))

// QuoteEscapeRelevant proves the spelling can contain a structured record.
// Quoting alone cannot introduce the required letters or punctuation.
func QuoteEscapeRelevant(mask [4]uint64) bool {
	// Unescaping \" \\ \/ \n \r \t (without \u or \x) cannot introduce new letters, digits, or @ $ _ : [ < ! .
	has := func(c byte) bool { return mask[c>>6]&(uint64(1)<<(c&63)) != 0 }
	const digitBits = uint64(0x3ff) << '0'
	const ctorProtoLowerMask = (uint64(1) << ('c' - 64)) | (uint64(1) << ('o' - 64)) | (uint64(1) << ('n' - 64)) |
		(uint64(1) << ('s' - 64)) | (uint64(1) << ('t' - 64)) | (uint64(1) << ('r' - 64)) | (uint64(1) << ('u' - 64)) |
		(uint64(1) << ('p' - 64)) | (uint64(1) << ('y' - 64)) | (uint64(1) << ('e' - 64))
	foldedAlpha := mask[1] | ((mask[1] & (uint64(0x3ffffff) << 1)) << 32)
	return has('@') || has('$') || has('<') || has('!') ||
		(has('[') && has('.') && has(',')) ||
		(has('_') && has(':')) ||
		((mask[1] & ctorProtoLowerMask) == ctorProtoLowerMask) ||
		(has(':') && mask[0]&digitBits != 0 && (has('O') || has('o') || has('C') || has('c'))) ||
		(has('.') && (foldedAlpha&InvokerCommonLetters) == InvokerCommonLetters)
}

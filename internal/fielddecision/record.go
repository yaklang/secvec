// Package fielddecision applies policy to value facts. It has neither
// access to field contents nor a dependency on a scanning engine.
package fielddecision

// RecordClass is a semantic role assigned by the declaration. Several
// spellings can emit the same class. No class alone supplies a verdict.
type RecordClass uint64

const (
	BinaryPrefix RecordClass = 1 << iota
	TextPrefix
	FormatName
	ReduceName
	VersionName
	ContainerName
	TokenPrefix
	ObjectStart
	ObjectEnd
	QuotedToken
	ObjectType
	CommandKey
	IDWord
	HexStream
)

// These are classes observed on the last requested octet layer, not
// the union of outer and inner spellings.
type OctetClass uint64

const (
	Line OctetClass = 1 << iota
	Trailer
	ShortMarker
	LongMarker
	Operation
	FrameTerm
	NewLine
	StartsWithLine
	StartsWithLong
	StartsWithFrame
	VersionByte
)

type Record struct {
	Classes             RecordClass
	Octets              OctetClass
	Length, OctetLength int
	Layer               uint8
	Known               bool
}

type RecordVerdict uint8

const (
	Unobserved RecordVerdict = iota
	NoRecord
	EscapedLine
	EscapedPair
	EscapedFrame
	FrameDescriptor
	HessianContainer
	LeadingToken
	NestedToken
	NestedObject
	EncodedHex
)

// RecordDecision preserves policy order. A span by itself is never a
// confirmed token. The independent transfer reader must confirm it.
func RecordDecision(f Record, leading, nested bool) RecordVerdict {
	if !f.Known {
		return Unobserved
	}
	if f.Layer > 0 && f.Layer <= 2 {
		x := f.Octets
		if x&(NewLine|StartsWithLine|Line|Trailer) == NewLine|Line|Trailer {
			return EscapedLine
		}
		if x&(ShortMarker|LongMarker|StartsWithLong|Operation) == ShortMarker|LongMarker|Operation {
			return EscapedPair
		}
		if f.OctetLength >= 12 && x&(StartsWithFrame|VersionByte|FrameTerm) == StartsWithFrame|VersionByte|FrameTerm {
			return EscapedFrame
		}
	}
	c := f.Classes
	if (c&BinaryPrefix != 0 || c&TextPrefix != 0 && f.Length > 5) && c&(FormatName|ReduceName) == FormatName|ReduceName {
		return FrameDescriptor
	}
	if c&(VersionName|ContainerName) == VersionName|ContainerName {
		return HessianContainer
	}
	if c&TokenPrefix != 0 && leading {
		return LeadingToken
	}
	if c&(ObjectStart|ObjectEnd) == ObjectStart|ObjectEnd {
		if c&QuotedToken != 0 && nested {
			return NestedToken
		}
		if c&(ObjectType|CommandKey|IDWord) == ObjectType|CommandKey|IDWord {
			return NestedObject
		}
	}
	if c&HexStream != 0 && f.Length >= 24 {
		return EncodedHex
	}
	return NoRecord
}

// ConfirmToken applies the transfer verdict only at the point where a
// transfer outranks the field evidence. It cannot upgrade an unknown view.
func (v RecordVerdict) ConfirmToken(nested, confirmed bool) RecordVerdict {
	if !confirmed || (v != NoRecord && v != NestedObject) {
		return v
	}
	if nested {
		return NestedToken
	}
	return LeadingToken
}

func (v RecordVerdict) Label() string {
	switch v {
	case EscapedLine:
		return "python_pickle_escaped_v0_gadget"
	case EscapedPair:
		return "python_pickle_escaped_v4_gadget"
	case EscapedFrame:
		return "python_pickle_escaped_frame_gadget"
	case FrameDescriptor:
		return "python_pickle_frame_descriptor"
	case HessianContainer:
		return "java_hessian_1_gadget"
	case LeadingToken:
		return "python_pickle_base64_gadget"
	case NestedToken:
		return "nested_json_pickle_stream"
	case NestedObject:
		return "nested_json_php_object_cmd"
	case EncodedHex:
		return "base64_hex_java_serialization_stream"
	}
	return ""
}

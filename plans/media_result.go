package plans

import (
	"github.com/yaklang/minirehs/ragel"
)

// RPCFormat describes the framing and coding of a projected RPC body.
type RPCFormat uint8

const (
	RPCProto RPCFormat = 1 << iota
	RPCFramed
	RPCText
	RPCConnect
	RPCJSON
	RPCUnknown
)

// JSONFormat distinguishes a single body from a sequence of JSON records.
type JSONFormat uint8

const (
	JSONSingle JSONFormat = iota
	JSONLines
)

// MediaType is the detached classification of one Content-Type occurrence.
type MediaType uint64

// Has tests whether any requested class is present.
func (m MediaType) Has(bits MediaType) bool { return m&bits != 0 }

// RPC returns the framed or standalone protocol selected by the essence.
func (m MediaType) RPC() RPCFormat {
	if !m.Has(CTApplication) {
		return 0
	}
	if m.Has(CTProto) {
		return RPCProto
	}
	if !m.Has(CTStream) {
		return 0
	}
	v := RPCFramed
	if m.Has(CTTextStream) {
		v |= RPCText
	}
	if m.Has(CTConnect) {
		v |= RPCConnect
	}
	switch {
	case m.Has(CTStreamProto):
		return v | RPCProto
	case m.Has(CTStreamJSON):
		return v | RPCJSON
	default:
		return v | RPCUnknown
	}
}

// JSON reports whether the declared body is a JSON document or record stream.
func (m MediaType) JSON() (bool, JSONFormat) {
	if m.Has(CTLines) {
		return true, JSONLines
	}
	return m.Has(CTJSON), JSONSingle
}

// DeclaredMedia is used only when a caller already owns the media string without a
// corresponding wire occurrence (e.g. an isolated response body).
func DeclaredMedia(ct string) MediaType {
	var f ragel.MediaFacts
	Media().ReadInto([]byte(ct), nil, &f)
	return mediaClasses(&f, ct)
}

func mediaClasses(f *ragel.MediaFacts, ct string) MediaType {
	m := MediaType(f.Classes)
	// Imported forms accept horizontal padding only. Delimiter and argument
	// bytes have no influence on the leading component's trim policy.
	if f.PrefixTags&2 != 0 {
		m &^= CTForm
	}
	if f.NonASCII {
		rebind := MediaType(CTJSON | CTPlainJSON | CTLines | CTMarkdown)
		if m.Has(CTApplication) {
			rebind |= CTProto | CTStream | CTTextStream | CTConnect | CTStreamProto | CTStreamJSON
		}
		if alternative, ok := f.UnicodeAnchors(ct); ok {
			m = m&^rebind | MediaType(alternative)&rebind
		}
	}
	return m
}

// IsRPC selects strict framing for screening and broad visibility for dissection.
func (m MediaType) IsRPC(screen bool) bool {
	if screen {
		return m.RPC() != 0
	}
	return m.Has(CTRawRPC)
}

// MediaValue retains either an owned spelling or a borrowed span of
// caller storage. Do not modify the borrowed span while using the result.
// Classes and Special are detached and safe to retain independently.
type MediaValue struct {
	Status   ragel.GrammarStatus
	Name     string
	Borrowed []byte
	Classes  MediaType
	Special  bool
}

// Values returns a self-contained copy suitable for retaining across headers.
func (v MediaValue) Values() (string, MediaType, bool) {
	name := v.Name
	if v.Borrowed != nil {
		name = string(v.Borrowed)
	}
	return name, v.Classes, v.Special
}

// MediaSpace is the storage required to retain the projected spelling
// without copying the input for canonical or already-folded long values.
// Pass the byte length of the same trimmed header occurrence.
func (c *Control) MediaSpace(n int) int {
	if n <= len(c.Folded) {
		if n > 0 && c.Media.Canonical == "" {
			return n
		}
	} else if !c.Media.NonASCII && c.Media.Upper {
		return n
	}
	return 0
}

// ReadMedia is the isolated-value entry point. A header already parsed by
// Head.SplitHeader should use Control.ProjectMedia instead. A nil buffer
// requests an owned result. Non-nil storage must not overlap raw.
func ReadMedia(raw, storage []byte) MediaValue {
	var c Control
	var lower []byte
	if len(raw) <= len(c.Folded) {
		lower = c.Folded[:]
	}
	Media().ReadInto(raw, lower, &c.Media)
	return c.materializeMedia(raw, storage, false)
}

// ProjectMedia consumes committed header facts. Pass the exact value
// returned by PropertyLine.Value, with storage disjoint from that value
// and the control. With a non-nil buffer Borrowed can refer to either raw
// or storage. A short buffer falls back to an owned result.
func (c *Control) ProjectMedia(raw, storage []byte) MediaValue {
	return c.materializeMedia(raw, storage, true)
}

func (c *Control) materializeMedia(raw, storage []byte, prefix bool) MediaValue {
	f := &c.Media
	n := len(raw)
	if f.Start < 0 || f.End-f.Start != n {
		return MediaValue{Status: ragel.Invalid}
	}
	v := MediaValue{Status: f.Status, Special: f.Tags&1 != 0}
	switch {
	case n <= len(c.Folded):
		v.Name = f.Canonical
		if v.Name == "" && n > 0 {
			if len(storage) >= n {
				v.Borrowed = storage[:n:n]
				copy(v.Borrowed, c.Folded[:n])
			} else {
				v.Name = string(c.Folded[:n])
			}
		}
	case f.NonASCII:
		// Only the independent Unicode spelling can change byte length.
		v.Name = ragel.FoldUnicodeLowerBytes(raw)
		var mapped ragel.MediaFacts
		Media().ReadInto([]byte(v.Name), nil, &mapped)
		v.Classes = mediaClasses(&mapped, v.Name)
		v.Status |= mapped.Status
		v.Special = mapped.Tags&1 != 0
		return v
	case !f.Upper:
		if storage == nil {
			v.Name = string(raw)
		} else {
			v.Borrowed = raw[:n:n]
		}
	case !prefix:
		// Isolated values have no prefix captured by the property reader.
		v.Name = ragel.FoldASCIIString(string(raw), false)
	default:
		buf := storage
		if len(buf) < n {
			buf = make([]byte, n)
		}
		buf = buf[:n:n]
		if !c.CopyMedia(buf, raw) {
			return MediaValue{Status: f.Status | ragel.Invalid}
		}
		if len(storage) >= n {
			v.Borrowed = buf
		} else {
			v.Name = string(buf)
		}
	}
	v.Classes = MediaType(f.Classes)
	if f.NonASCII || f.PrefixTags&2 != 0 {
		if v.Borrowed != nil {
			v.Classes = mediaClasses(f, string(v.Borrowed))
		} else {
			v.Classes = mediaClasses(f, v.Name)
		}
	}
	return v
}

// EntityView couples a media classification to its selected body plan.
type EntityView struct {
	MediaType
	Selected BodyFacts
}

// Active requires the selection to be known and enabled.
func (v EntityView) Active(id ragel.FactID) bool {
	yes, known := v.Selected.Get(id)
	return known && yes
}

// ProjectEntity reuses the committed selection when it belongs to the same direction and occurrence.
func ProjectEntity(plan *Direction, head *Head, m MediaType) EntityView {
	if plan == nil {
		return EntityView{MediaType: m}
	}
	if head != nil && head.plan == plan && head.Framing != Undecided && head.Media.Status == 0 && head.Media.Classes == ragel.Class(m) {
		return EntityView{m, head.Body}
	}
	// Legacy captures can supply a separate or normalized view. It can
	// request additional inspection even on conflicting declarations.
	// The original ambiguity is left intact for framing policy.
	return EntityView{m, plan.ProjectBody(ragel.Class(m))}
}

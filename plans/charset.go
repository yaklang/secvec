package plans

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// TextCodec selects an external character encoding by an exact MIME label.
type TextCodec uint8

const (
	CodecGB18030 = iota
	CodecGBK
	CodecShiftJIS
)

var declaredCharsetPlan = func() *ragel.BytePatternPlan {
	p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
		Patterns: []ragel.BytePattern{
			{ID: CodecGB18030, Text: "gb18030", FoldASCII: true},
			{ID: CodecGBK, Text: "gbk", FoldASCII: true},
			{ID: CodecShiftJIS, Text: "shift_jis", FoldASCII: true},
			{ID: CodecShiftJIS, Text: "shift-jis", FoldASCII: true},
			{ID: CodecShiftJIS, Text: "sjis", FoldASCII: true},
		},
	})
	if err != nil {
		panic(err)
	}
	return p
}()

// declaredCodec projects just the first charset. Consume the remainder to
// preserve malformed and duplicate flags, even after the first match.
func declaredCodec(ct string) (TextCodec, bool, ragel.GrammarStatus) {
	var reader ragel.MIMEReader
	if err := reader.Reset(mimeParamPlan, 0); err != nil {
		return 0, false, ragel.Invalid
	}
	b := []byte(ct)
	start, end := -1, 0
	for off := 0; !reader.Done(); {
		var e ragel.MIMEParameter
		n, ok, err := reader.Next(b[off:], true, &e)
		if err != nil {
			return 0, false, ragel.Invalid
		}
		off += n
		if ok && e.Role == mimeCharset && !e.Duplicate && (e.Terminated || e.Quote != 0 || e.ValueStart != e.ValueEnd) {
			start, end = e.ValueStart, e.ValueEnd
		}
	}
	if start < 0 {
		return 0, false, 0
	}
	if reader.Status() != 0 {
		return 0, false, ragel.Invalid
	}
	switch declaredCharsetPlan.MatchExactString(ct[start:end]) {
	case 1 << CodecGB18030:
		return CodecGB18030, true, 0
	case 1 << CodecGBK:
		return CodecGBK, true, 0
	case 1 << CodecShiftJIS:
		return CodecShiftJIS, true, 0
	}
	return 0, false, 0
}

// Decode an explicit text charset after content/transfer decoding and
// before any delimiter is interpreted. A trail byte in one of these
// encodings can itself look like punctuation. Never guess a charset
// from high bytes, filenames, or text in an unrelated MIME parameter.
func (o CharsetOptions) readDeclared(body []byte, ct string, budget int) ([]byte, bool, ragel.GrammarStatus) {
	codec, known, st := declaredCodec(ct)
	if !known {
		return body, false, st
	}
	if o.Transcode == nil || len(body) >= 2 && (body[0] == 0xfe && body[1] == 0xff || body[0] == 0xff && body[1] == 0xfe) ||
		len(body) >= 3 && body[0] == 0xef && body[1] == 0xbb && body[2] == 0xbf {
		return body, false, ragel.Invalid
	}
	// Three UTF-8 bytes per source byte covers single-byte kana, the
	// euro sign and decoder replacement. Bound the multiplication too.
	n := max(0, budget)
	if len(body) <= n/3 {
		n = len(body) * 3
	}
	out := o.space(n)
	written, issue := o.Transcode(codec, out[:n], body)
	if written < 0 || written > n {
		return body, false, ragel.Invalid
	}
	// A decoder may substitute U+FFFD without an error. This is ambiguous even
	// when that code point was intentional. Keep the wire evidence and
	// report incomplete coverage instead of trusting replacement text.
	if issue == ragel.Invalid || ragel.HasUTF8Replacement(out[:written]) {
		return body, false, issue | ragel.Invalid
	}
	return out[:written:written], true, issue
}

const (
	CharsetText = iota
	CharsetDeclared
	CharsetUTF7
	CharsetUTF16
	CharsetUTF16BE
	CharsetGRPCWebText
	CharsetPlusJSON
	CharsetProto
	CharsetMultipart
	CharsetForm
)

var charsetMedia = func() *ragel.MediaClassPlan {
	const mc = ragel.MediaRuleWholeContains
	p, err := ragel.CompileMediaClassPlan(ragel.MediaClassSpec{Rules: []ragel.MediaClassRule{
		{Bit: CharsetText, Text: "text/", Scope: ragel.MediaRuleWholePrefix},
		{Bit: CharsetDeclared, Text: "charset", Scope: mc}, {Bit: CharsetUTF7, Text: "utf-7", Scope: mc},
		{Bit: CharsetUTF16, Text: "utf-16", Scope: mc}, {Bit: CharsetUTF16BE, Text: "utf-16be", Scope: mc},
		{Bit: CharsetGRPCWebText, Text: "grpc-web-text", Scope: mc},
		{Bit: CharsetPlusJSON, Text: "+json", Scope: mc}, {Bit: CharsetProto, Text: "proto", Scope: mc},
		{Bit: CharsetMultipart, Text: "multipart/", Scope: mc}, {Bit: CharsetForm, Text: "x-www-form-urlencoded", Scope: mc},
	}})
	if err != nil {
		panic(err)
	}
	return p
}()

func CharsetMedia() *ragel.MediaClassPlan { return charsetMedia }

// CharsetOptions specifies one isolated body view. Reserve returns
// caller-owned, disjoint, empty storage with at least n bytes of capacity.
// Spare is an optional hint for expansion into the current arena.
type CharsetOptions struct {
	// Transcode is required only when a supported external codec was
	// explicitly declared. A missing decoder yields Invalid, never a guess.
	Transcode func(codec TextCodec, dst, src []byte) (int, ragel.GrammarStatus)

	Limit, Spare    int
	Screen, Offsets bool
	Reserve         func(n int) []byte
}

// CharsetResult retains original bytes when no transform commits.
// RawOffsets maps each byte and the end of a mathematical spelling.
// Other views make no exact-offset claim.
type CharsetResult struct {
	Body       []byte
	Changed    bool
	Status     ragel.GrammarStatus
	RawOffsets []int32
	Spelling   *ragel.SpellingTape
}

func (o CharsetOptions) space(n int) []byte {
	if o.Reserve != nil {
		if b := o.Reserve(n); cap(b) >= n {
			return b[:0]
		}
	}
	return make([]byte, 0, n)
}

// ShiftCandidate recognizes syntax only. An explicit declaration uses
// the full field. Implicit evidence has a bounded sampling window.
func ShiftCandidate(b []byte, contentType string) bool {
	return vecplan.ShiftedText().Detect(b, CharsetMedia().ClassifyString(contentType)&(1<<CharsetUTF7) != 0)
}

// Read selects at most one materialized view. The caller decides whether
// to use a changed prefix with an incomplete status.
func (o CharsetOptions) Read(body []byte, contentType string) CharsetResult {
	v := CharsetResult{Body: body}
	if len(body) == 0 {
		return v
	}
	if o.Limit < 0 {
		v.Status = ragel.Invalid
		return v
	}
	cm := CharsetMedia().ClassifyString(contentType)
	const both = 1<<CharsetText | 1<<CharsetDeclared
	if o.Screen && cm&both == both {
		if t := o.Declared(body, contentType); t.Changed || t.Status != 0 {
			return t
		}
	}
	var declared ragel.WordOrder
	if cm&(1<<CharsetUTF16BE) != 0 {
		declared = ragel.BigWords
	} else if cm&(1<<CharsetUTF16) != 0 {
		declared = ragel.LittleWords
	}
	if order := ragel.DetectWordOrder(body, declared); order != 0 {
		if len(body) >= 2 && (body[0] == 0xff && body[1] == 0xfe || body[0] == 0xfe && body[1] == 0xff) {
			body = body[2:]
		}
		n := min(len(body)/2, o.Limit)
		if n <= o.Spare/3 {
			n = min(n*3, o.Limit)
		}
		v.Body, v.Status = ragel.AppendUTF16(o.space(n), body, order == ragel.BigWords, o.Limit)
		v.Changed = true
		return v
	}
	explicit := cm&(1<<CharsetUTF7) != 0
	if plan := vecplan.ShiftedText(); plan.Detect(body, explicit) {
		dst := o.space(min(len(body), o.Limit))
		b, changed, status := plan.Decode(body, o.Limit, o.Screen && !explicit, dst)
		if !explicit {
			status &^= ragel.Invalid
		}
		if changed {
			v.Body, v.Changed, v.Status = b, true, status
		} else {
			v.Status = status & ragel.Invalid
		}
		return v
	}
	if len(body) <= o.Limit {
		b, offsets, n, spelling := ragel.FoldMathSpelling(body, nil, nil, o.Offsets, o.Reserve)
		if n >= 2 {
			v.Body, v.RawOffsets, v.Changed, v.Spelling = b, offsets, true, spelling
		}
	}
	return v
}

func (o CharsetOptions) Declared(body []byte, ct string) CharsetResult {
	if o.Limit < 0 {
		return CharsetResult{Body: body, Status: ragel.Invalid}
	}
	b, changed, st := o.readDeclared(body, ct, o.Limit)
	return CharsetResult{Body: b, Changed: changed, Status: st}
}

package vecplan

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

const (
	SegmentPlainStop uint16 = 1 << iota
	SegmentQuoteStop
	SegmentLineStop
	SegmentBlockStop
	SegmentPercent
	SegmentEscape
	SegmentReference
	SegmentOtherBase64
	SegmentOtherComponent
	SegmentPlus
	SegmentInspected
	SegmentLongPlainStop
	SegmentLongQuoteStop
	SegmentStage0Unsafe
)

const (
	stage0QueryReject0 = uint64(0xffffffff) | (1 << '"') | (1 << '#') | (1 << '$') | (1 << '%') |
		(1 << '&') | (1 << '\'') | (1 << '(') | (1 << ')') | (1 << '*') | (1 << '/') |
		(1 << ';') | (1 << '<') | (1 << '=') | (1 << '>') | (1 << '?')
	stage0QueryReject1 = (1 << ('@' - 64)) | (1 << ('[' - 64)) | (1 << ('\\' - 64)) | (1 << (']' - 64)) |
		(1 << ('^' - 64)) | (1 << ('`' - 64)) | (1 << ('{' - 64)) | (1 << ('|' - 64)) |
		(1 << ('}' - 64)) | (1 << ('~' - 64)) | (uint64(1) << 63)
)

var segmentByte = func() (table [256]uint16) {
	for i := range table {
		c := byte(i)
		var f uint16
		switch c {
		case '\n', '\r', '/', '\'', '"', '`', '{', '}', '[', ']', '(', ')', '<':
			f |= SegmentLongPlainStop
		}
		switch c {
		case '\\', '\'', '"', '`', '\n':
			f |= SegmentLongQuoteStop
		}
		switch c {
		case '\'', '"', '`', '~', '<', '/', '(', ')', '[', ']', '{', '}':
			f |= SegmentPlainStop
		}
		switch c {
		case '\\', '\'', '"', '`', '~', '<':
			f |= SegmentQuoteStop
		}
		switch c {
		case '\n', '`', '~', '<':
			f |= SegmentLineStop
		}
		switch c {
		case '*', '`', '~', '<':
			f |= SegmentBlockStop
		}
		switch c {
		case '%':
			f |= SegmentPercent
		case '\\':
			f |= SegmentEscape
		case '&':
			f |= SegmentReference
		case '+':
			f |= SegmentPlus
		}
		if !isASCIIAlpha(c) && c-'0' > 9 && c != '%' && c != '+' {
			// Percent escapes can contribute bytes to either alphabet.
			if c != '/' && c != '=' {
				f |= SegmentOtherBase64
			}
			if c != '_' && c != '.' && c != '-' && c != '~' {
				f |= SegmentOtherComponent
			}
		}
		if c >= 128 || (c < 64 && stage0QueryReject0&(uint64(1)<<c) != 0) || (c >= 64 && stage0QueryReject1&(uint64(1)<<(c-64)) != 0) {
			f |= SegmentStage0Unsafe
		}
		table[i] = f
	}
	return
}()

func isASCIIAlpha(b byte) bool { return b|32 >= 'a' && b|32 <= 'z' }

// Alphabet returns an independent table for plans that fuse the same
// classifications into their field delimiter transitions.
func Alphabet() [256]uint16 { return segmentByte }

const (
	SpaceCount   = fieldplan.SpaceCount
	WeirdCount   = fieldplan.WeirdCount
	HighCount    = fieldplan.HighCount
	ControlCount = fieldplan.ControlCount
	CarrierCount = fieldplan.CarrierCount
	PointCount   = fieldplan.PointCount
	SlashCount   = fieldplan.SlashCount
	EscapeCount  = fieldplan.EscapeCount
)

func surface() *ragel.SurfaceSpec {
	return &ragel.SurfaceSpec{
		CheckUTF8: true, Syntax: true,
		Flags: segmentByte, Quotes: "'\"\x60", Escape: '\\', Pairs: "()[]{}",
		LineOpen: "//", ExceptBeforeLine: ':', LineEnd: '\n', BlockOpen: "/*", BlockClose: "*/",
		Infix: '\'', Prefixes: "rRbBfFuU",
		Markers: 1<<(TildeFence-1) | 1<<(BacktickFence-1), Interior: 1 << (BlockStart - 1), Minimum: 6,
	}
}

var encodedAlphabet = ragel.BuildByteSetMask("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=-_%")

// OutsideEncodedASCII reports ASCII evidence outside the shared token
// alphabet. A high byte alone is not an ASCII exclusion.
func OutsideEncodedASCII(mask *[4]uint64) bool {
	return mask[0]&^encodedAlphabet[0] != 0 || mask[1]&^encodedAlphabet[1] != 0
}

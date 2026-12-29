package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// SegmentKind classifies the syntactic boundary origin of a zero-copy segment span.
type SegmentKind uint8

const (
	SegKindPlain         SegmentKind = iota
	SegKindMarkdownFence             // Segment inside ``` or ~~~ code fence
	SegKindHTMLCodeBlock             // Segment inside <pre>...</pre> or <code>...</code>
	SegKindParagraph                 // Natural prose paragraph separated by \n\n
	SegKindCodeStatement             // Quote- & bracket-safe JS/JSON/code statement boundary
)

const (
	singleSegmentFastThreshold = 1536
	defaultTargetSegmentBytes  = 2048
	defaultHardMaxSegmentBytes = 4096
)

// SegmentSpan represents a zero-copy byte range [Start, End) within raw input bytes.
type SegmentSpan struct {
	Start       int
	End         int
	Kind        SegmentKind
	StartsFence bool // True when segment starts inside a Markdown/HTML code fence
}

type segSplitInfo struct {
	observed        segmentFlags
	unclosedQ       bool
	bracketImb      int
	docOuterJSON    bool
	docStartsMarkup bool
}

// SplitSegments partitions raw into zero-copy syntax-aware SegmentSpans without splitting
// identifiers, string constants, or attack keywords across boundaries.
//
//   - For len(raw) <= 1536 (with default maxSegBytes): returns a single SegmentSpan{0, len(raw)}.
//   - For longer payloads (.min.js bundles, source files, large JSONs, 20KB+ Markdown/HTML articles):
//     1. Priority 1: isolates ``` / ~~~ / <pre>...</pre> code fences and \n\n prose paragraphs;
//     2. Priority 2: tracks single/double/template quotes & bracket depth, cutting after
//     statement/element boundaries (';', '},', '};', ']\n', '\n', ',') near target ~2048B (hard max 4096B).
func SplitSegments(raw []byte, maxSegBytes int) []SegmentSpan {
	if len(raw) == 0 {
		return nil
	}
	spans, _ := splitSegmentsInto(raw, maxSegBytes, nil)
	return spans
}

func splitSegmentsInto(raw []byte, maxSegBytes int, dst []SegmentSpan) ([]SegmentSpan, segSplitInfo) {
	facts := vecplan.SectionLayout().Append(raw, maxSegBytes, nil)
	parts := facts.Parts
	dst = dst[:0]
	for i := 0; i < parts.Count(); i++ {
		part, _ := parts.At(i)
		dst = append(dst, partSpan(part))
	}
	return dst, sectionInfo(facts)
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func sectionInfo(facts ragel.LayoutFacts) segSplitInfo {
	parts := facts.Parts
	info := segSplitInfo{unclosedQ: parts.Unclosed, bracketImb: parts.Imbalance,
		docOuterJSON:    vecplan.OuterObject(facts.Envelope, facts.Mask[0]&(uint64(1)<<';') != 0),
		docStartsMarkup: facts.Envelope.Starts != 0,
	}
	if facts.Complete {
		info.observed = segmentInspected | segmentFlags(facts.Flags)
	}
	return info
}

// Segment inspection visits every byte, including comment and quote
// contents. Record which whole-value decoders could still apply without
// another pass over the input. An early fence exit leaves no such proof.
type segmentFlags uint16

const (
	segmentPlainStop      segmentFlags = segmentFlags(vecplan.SegmentPlainStop)
	segmentQuoteStop      segmentFlags = segmentFlags(vecplan.SegmentQuoteStop)
	segmentLineStop       segmentFlags = segmentFlags(vecplan.SegmentLineStop)
	segmentBlockStop      segmentFlags = segmentFlags(vecplan.SegmentBlockStop)
	segmentPercent        segmentFlags = segmentFlags(vecplan.SegmentPercent)
	segmentEscape         segmentFlags = segmentFlags(vecplan.SegmentEscape)
	segmentReference      segmentFlags = segmentFlags(vecplan.SegmentReference)
	segmentOtherBase64    segmentFlags = segmentFlags(vecplan.SegmentOtherBase64)
	segmentOtherComponent segmentFlags = segmentFlags(vecplan.SegmentOtherComponent)
	segmentPlus           segmentFlags = segmentFlags(vecplan.SegmentPlus)
	segmentInspected      segmentFlags = segmentFlags(vecplan.SegmentInspected)
	segmentLongPlainStop  segmentFlags = segmentFlags(vecplan.SegmentLongPlainStop)
	segmentLongQuoteStop  segmentFlags = segmentFlags(vecplan.SegmentLongQuoteStop)
	segmentStage0Unsafe   segmentFlags = segmentFlags(vecplan.SegmentStage0Unsafe)
)

var segmentByte = func() (table [256]segmentFlags) {
	for i, f := range vecplan.Alphabet() {
		table[i] = segmentFlags(f)
	}
	return
}()

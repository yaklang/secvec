package vecplan

import "github.com/yaklang/minirehs/ragel"

// DocumentSections binds syntax to the text subscription. Prefixes and
// indicators are local to each independent field.
func DocumentSections() *ragel.PartitionPlan { return sections }

// HTTPDetectorSections uses the same surface grammar as DocumentSections while
// keeping HTTP field scans single-segment up to the sampling window width
// (16,128 B = 16,384 - 256 radius), matching v0.4.2 HTTP screening so
// full-field statistics, provenance, and JSON-LD context remain intact.
func HTTPDetectorSections() *ragel.PartitionPlan { return httpDetectorSections }

var sections = compileDocumentSections(1536, 2048, 12288, 3584, true)
var httpDetectorSections = compileDocumentSections(16128, 16128, 16128, 16128, false)

func compileDocumentSections(short, target, wideAfter, wideTarget int, splitFences bool) *ragel.PartitionPlan {
	spec := ragel.PartitionSpec{
		Surface: *surface(), PlainStop: SegmentLongPlainStop, Short: short, Target: target, WideAfter: wideAfter, WideTarget: wideTarget, MaxParts: 16384,
		ParagraphMin: 512, SafePrefix: 64, Backtrack: 96, DepthLimit: 2, Indent: " \t>", Padding: " \t\r",
		Whitespace: " \t\r", Protected: "_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789%\\",
		DeepPairs: "(){}", MaxIndent: 14, MinRun: 3,
		Statement: ';', Separator: ',', RelaxClose: '}', RelaxSpace: ' ', CR: '\r', Inline: '\x60',
	}
	if splitFences {
		spec.Fence = "\x60~"
		spec.Open = "<pre"
		spec.Close = "</pre>"
		spec.AfterOpen = "> \t"
	}
	p, err := ragel.CompilePartitions(spec)
	if err != nil {
		panic(err)
	}
	return p
}

// DocumentIntervals declares parent anchors and two independent leading
// views. The continuation alphabet belongs to this view only.
func DocumentIntervals() *ragel.PartitionActionsSpec {
	return &ragel.PartitionActionsSpec{
		Trim: " \t\r\n\v\f", EscapeSet: "%\\&", Prefixes: []string{"<", "\"><", "'><", "javascript:", "{%", "{{", "$" + "{jndi:"},
		ShortLimit: 512, ShortEscapeScale: 6, LongLimit: 1024, Continuation: '%', EncodingWidth: 3, TrimUTF8: true,
	}
}

func OuterObject(v ragel.PartitionEnvelope, semicolon bool) bool {
	if v.Trimmed < 4 {
		return false
	}
	return (v.First == '{' && v.Last == '}' && (v.Second == '"' || v.Second == '}')) ||
		(v.First == '[' && v.Last == ']' && (v.Second == '{' || v.Second == '"' || v.Second == ']') && !semicolon)
}

// SectionLayout specializes the same boundary plan for callers requiring
// offsets and envelope facts without content, grammar islands or a model.
var sectionLayout = func() *ragel.PartitionLayout {
	s := surface()
	x, err := sections.Layout(surfaceWords(), s.Markers, s.Interior, *DocumentIntervals())
	if err != nil {
		panic(err)
	}
	return x
}()

func SectionLayout() *ragel.PartitionLayout { return sectionLayout }

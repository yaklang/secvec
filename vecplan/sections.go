package vecplan

import "github.com/yaklang/minirehs/ragel"

// DocumentSections binds syntax to the text subscription. Prefixes and
// indicators are local to each independent field.
func DocumentSections() *ragel.PartitionPlan { return sections }

var sections = func() *ragel.PartitionPlan {
	p, err := ragel.CompilePartitions(ragel.PartitionSpec{
		Surface: *surface(), PlainStop: SegmentLongPlainStop, Short: 1536, Target: 2048, WideAfter: 12288, WideTarget: 3584, MaxParts: 16384,
		ParagraphMin: 512, SafePrefix: 64, Backtrack: 96, DepthLimit: 2, Fence: "\x60~", Indent: " \t>", Padding: " \t\r",
		Whitespace: " \t\r", Protected: "_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789%\\",
		DeepPairs: "(){}", MaxIndent: 14, MinRun: 3, Open: "<pre", Close: "</pre>", AfterOpen: "> \t",
		Statement: ';', Separator: ',', RelaxClose: '}', RelaxSpace: ' ', CR: '\r', Inline: '\x60',
	})
	if err != nil {
		panic(err)
	}
	return p
}()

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

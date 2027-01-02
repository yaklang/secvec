package vecplan

import "github.com/yaklang/minirehs/ragel"

// ArchiveLayout declares the wire coordinates of the three ZIP record
// types and the fixed ustar fields. Header signatures are case-sensitive.
// Text labels and the two relative path separators use shared folded terms.
type ArchiveLayout struct {
	layout *ragel.BinaryLayout
	labels [3]*ragel.LiteralMask
}

func NewArchiveLayout(limit int) *ArchiveLayout {
	terms := func(text ...string) *ragel.LiteralMask {
		entries := make([]ragel.LiteralBit, len(text))
		for i, v := range text {
			entries[i] = ragel.LiteralBit{Text: v}
		}
		m, err := ragel.CompileLiteralMask(entries)
		if err != nil {
			panic(err)
		}
		return m
	}
	labels := [3]*ragel.LiteralMask{
		terms("linkname="), terms("tar ", "typeflag="), terms("symlink", "hardlink", "typeflag=1", "typeflag=2"),
	}
	layout, err := ragel.CompileBinaryLayout(ragel.BinaryLayoutSpec{
		Minimum: 12, Limit: limit, Samples: [2]ragel.BinaryProbe{{At: 156, Bytes: "12"}, {At: 157, Bytes: "\x00", Invert: true}}, At: 257, Exact: "ustar",
		Rows: [3]ragel.BinaryRecord{
			{Tag: [4]byte{'P', 'K', 3, 4}, Width: 30, Span: 26, Padding: 28, Size: 18},
			{Tag: [4]byte{'P', 'K', 1, 2}, Width: 46, Span: 28},
			{Tag: [4]byte{'P', 'K', 5, 6}, Width: 22, Count: 10, Offset: 16},
		},
		RangeMarker: terms("../", "..\\"), Labels: labels,
	})
	if err != nil {
		panic(err)
	}
	return &ArchiveLayout{layout: layout, labels: labels}
}
func (p *ArchiveLayout) Declare(b *ragel.Builder) error { return b.ObserveBinaryLayout(p.layout) }
func (p *ArchiveLayout) Plan() *ragel.BinaryLayout      { return p.layout }
func (p *ArchiveLayout) PossibleLabel(mask *[4]uint64) bool {
	return p.labels[0].Possible(mask) && (p.labels[1].Possible(mask) || p.labels[2].Possible(mask))
}
func (p *ArchiveLayout) Capture(f ragel.RegionFacts, v ragel.ViewSpec) (ragel.BinaryLayoutFacts, bool) {
	return p.layout.Capture(f, v)
}

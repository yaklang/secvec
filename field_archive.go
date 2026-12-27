package secvec

import "github.com/yaklang/minirehs/ragel"

const (
	archiveEdgeSpan   = 16384
	archiveFooterSpan = 8192
)

var archiveLiterals = func() *ragel.LiteralBoundsPlan {
	const name = "__HALT_COMPILER"
	p, err := ragel.CompileLiteralBounds(
		ragel.LiteralTerm{Text: name, FoldASCII: true},
		ragel.LiteralTerm{Text: name},
	)
	if err != nil {
		panic(err)
	}
	return p
}()

type archiveWindows struct {
	head, tail, footer bool
}

// The folded head and tail overlap on medium fields. Only a complete
// match inside the requested window counts. The narrower footer window
// requires the original case, and the object parser owns separate spans.
func archiveWindowsAt(m ragel.LiteralBounds, n int) archiveWindows {
	return archiveWindows{
		head:   m[0].InPrefix(min(n, archiveEdgeSpan)),
		tail:   n > archiveEdgeSpan && m[0].InSuffix(n-archiveEdgeSpan),
		footer: m[1].InSuffix(max(0, n-archiveFooterSpan)),
	}
}

func (f literalEvidence) archiveMarkers(full []byte) archiveWindows {
	m := f.literalMargins(archiveLiterals, full, archiveEdgeSpan, archiveEdgeSpan)
	return archiveWindowsAt(m, len(full))
}

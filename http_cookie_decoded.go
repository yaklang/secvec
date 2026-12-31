//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
)

// Short punctuation has no Teddy literal. Use prefix DFAs on the
// relevant view only. High bytes on that view always require a separate
// policy decision and may not be excluded by an ASCII-only observer.
func boundaryPrefixes(track ragel.TrackMask, expressions ...string) *ragel.TrackClassifier {
	c, err := ragel.CompileASCIIClassifier(expressions, 128)
	if err != nil {
		panic(err)
	}
	p, err := ragel.CompileTrackClassifier(c, track, (1<<len(expressions))-1)
	if err != nil {
		panic(err)
	}
	return p
}

var destinationPrefix = boundaryPrefixes(ragel.TrackMaskRaw, `[A-Za-z][^:]{0,31}:`, `/[\x00-\x20/]`)

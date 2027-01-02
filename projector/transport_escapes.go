//go:build minirehs_regions

package projector

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// A missing or partial track can never certify the absence of an escape.
func SimpleEscapeSpelling(f ragel.LiteralProjection) bool {
	bits, ok := f.Following(vecplan.TransportEscapes())
	return ok && bits == 0
}

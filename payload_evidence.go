package secvec

import "github.com/yaklang/minirehs/ragel"

// A segment can contain several records. Genre attenuation is appropriate
// for a reference in an article, but can also hide an independent piece
// of evidence in a different record. Consult only bounded offsets already
// found by the scanner. Never search the winning segment a second time.
type payloadSpan struct {
	id       ragel.ChainID
	from, to int
}

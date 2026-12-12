//go:build minirehs_regions

package secvec

import (
	_ "embed"
	"sync"
)

// HTTPRegionRanker is a compact classifier trained on individually labelled
// payload prefixes. It needs neither the full parameter model nor any peers.
// Ranking priority is separate from the final request decision.
type HTTPRegionRanker httpForest

//go:embed assets/http_rank.svhf
var embeddedHTTPRank []byte

var defaultHTTPRanker = sync.OnceValues(func() (*HTTPRegionRanker, error) {
	return DecodeHTTPRegionRanker(embeddedHTTPRank)
})

// DefaultHTTPRegionRanker returns the immutable, shared region ranker.
func DefaultHTTPRegionRanker() (*HTTPRegionRanker, error) { return defaultHTTPRanker() }

// DecodeHTTPRegionRanker accepts only 88-component SVHRNK01 trees.
func DecodeHTTPRegionRanker(data []byte) (*HTTPRegionRanker, error) {
	m, err := decodeHTTPForest(data, "SVHRNK01", 88, 88)
	return (*HTTPRegionRanker)(m), err
}

func (m *HTTPRegionRanker) rank(prefix []float32, evidence float32) float32 {
	if len(m.trees) == 0 {
		return evidence
	}
	p := float32(sigmoid64((*httpForest)(m).margin(prefix)))
	// Compress the low end to avoid spending K on low-confidence fields.
	// Strong primitive evidence can independently exceed the expansion cut.
	return p*p + .125*evidence
}

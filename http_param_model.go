package secvec

import (
	_ "embed"
	"math"
	"sync"

	"github.com/yaklang/secvec/internal/featureplan"
)

// HTTPParamModel is a binary classifier for the request-only HTTPParamVector
// schema. It is immutable and can be shared by goroutines. Its trees and
// operating points are independent of the existing multi-class models.
type HTTPParamModel httpForest

// Shared tree representation. Each use has its own magic and width guard.
type httpForest struct {
	width                      int
	bias, weak, decision, high float64
	trees                      [][]httpParamNode
}

type httpParamNode struct {
	value       float64
	feature     uint16
	left, right uint8
}

const httpParamLeaf = featureplan.Leaf

// For float32 inputs the greatest float32 <= threshold preserves even
// non-representable float64 cuts and their inclusive equality convention.
func httpSplitFloor(threshold float64) float32 {
	x := float32(threshold)
	if float64(x) > threshold {
		return math.Nextafter32(x, float32(math.Inf(-1)))
	}
	return x
}

//go:embed assets/http_param.svhp
var embeddedHTTPParam []byte

var defaultHTTPParam = sync.OnceValues(func() (*HTTPParamModel, error) {
	return DecodeHTTPParamModel(embeddedHTTPParam)
})

// DefaultHTTPParamModel returns the optional pre-trained field classifier.
// NewDefaultEngine does not load it or change the legacy decision policy.
func DefaultHTTPParamModel() (*HTTPParamModel, error) {
	return defaultHTTPParam()
}

// InputDim is the trained prefix length of HTTPParamVector.
func (m *HTTPParamModel) InputDim() int { return m.width }

// DecodeHTTPParamModel accepts only SVHTTP01 models from the field trainer.
// The body contains a header, then one length-prefixed node array per
// tree. Branch targets are forward indices within their own array.
func DecodeHTTPParamModel(data []byte) (*HTTPParamModel, error) {
	m, err := decodeHTTPForest(data, "SVHTTP01", 88, DimPVec2x)
	return (*HTTPParamModel)(m), err
}

func decodeHTTPForest(data []byte, magic string, minWidth, maxWidth int) (*httpForest, error) {
	return decodeForest(data, magic, minWidth, maxWidth, false)
}

func decodeForest(data []byte, magic string, minWidth, maxWidth int, wide bool) (*httpForest, error) {
	f, err := featureplan.Decode(data, magic, minWidth, maxWidth, wide, func(j uint16, l, r uint8, x float64) httpParamNode {
		return httpParamNode{feature: j, left: l, right: r, value: x}
	})
	if err != nil {
		return nil, err
	}
	return &httpForest{width: f.Width, bias: f.Bias, weak: f.Weak, decision: f.Decision, high: f.High, trees: f.Trees}, nil
}

func splitFeature(n httpParamNode) uint16 { return n.feature }

// HTTPParamPrediction exposes three operating points fitted on disjoint
// calibration fields. Score ranks evidence and is not a deployment prior.
type HTTPParamPrediction struct {
	Score          float64 `json:"score"`
	SupportsHit    bool    `json:"supports_hit"`    // weak evidence for an existing alert
	IsAttack       bool    `json:"is_attack"`       // independent field decision
	HighConfidence bool    `json:"high_confidence"` // strict threshold for new evidence
}

func httpLeaf(nodes []httpParamNode, v []float32) float64 {
	node := nodes[0]
	for node.feature != httpParamLeaf {
		next := node.right
		if float64(v[node.feature]) <= node.value {
			next = node.left
		}
		node = nodes[next]
	}
	return node.value
}

func (m *httpForest) margin(v []float32) float64 {
	score := m.bias
	for _, nodes := range m.trees {
		score += httpLeaf(nodes, v)
	}
	return score
}

// Predict classifies one field without reading the raw value or the response.
func (m *HTTPParamModel) Predict(v *HTTPParamVector) HTTPParamPrediction {
	if m == nil || len(m.trees) == 0 || v == nil {
		return HTTPParamPrediction{}
	}
	x := (*httpForest)(m).margin(v[:])
	return HTTPParamPrediction{
		Score: sigmoid64(x), SupportsHit: x >= m.weak,
		IsAttack: x >= m.decision, HighConfidence: x >= m.high,
	}
}

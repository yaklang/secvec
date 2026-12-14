package secvec

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
	"errors"
	"math"
	"sync"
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

const httpParamLeaf = math.MaxUint16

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

// The caller fixes the wire layout before looking at the submitted
// header. Legacy files reserve byte 255 for a leaf. A wide forest can
// split on coordinate 255 and instead reserves uint16(65535).
func decodeForest(data []byte, magic string, minWidth, maxWidth int, wide bool) (*httpForest, error) {
	const header = 44
	nodeSize := 11
	if wide {
		nodeSize++
	}
	invalid := errors.New("secvec: invalid HTTP parameter model")
	if len(data) < header+sha256.Size || len(data) > 4<<20 || string(data[:8]) != magic {
		return nil, invalid
	}
	body := data[:len(data)-sha256.Size]
	hash := sha256.Sum256(body)
	if !bytes.Equal(hash[:], data[len(body):]) {
		return nil, invalid
	}
	le := binary.LittleEndian
	width, n := int(le.Uint16(body[8:])), int(le.Uint16(body[10:]))
	if width < minWidth || width > maxWidth || width%8 != 0 || n == 0 || n > 1024 {
		return nil, invalid
	}
	number := func(b []byte) float64 { return math.Float64frombits(le.Uint64(b)) }
	valid := func(v float64) bool { return !math.IsNaN(v) && math.Abs(v) <= 1e6 }
	m := &httpForest{
		width: width, bias: number(body[12:]), weak: number(body[20:]),
		decision: number(body[28:]), high: number(body[36:]),
		trees: make([][]httpParamNode, n),
	}
	if !valid(m.bias) || !valid(m.weak) || !valid(m.decision) || !valid(m.high) || m.weak > m.decision || m.decision > m.high {
		return nil, invalid
	}
	body = body[header:]
	for i := range m.trees {
		if len(body) == 0 {
			return nil, invalid
		}
		count := int(body[0])
		body = body[1:]
		if count == 0 || len(body) < nodeSize*count {
			return nil, invalid
		}
		nodes := make([]httpParamNode, count)
		var reached [256]bool
		reached[0] = true
		for j := range nodes {
			feature := uint16(body[0])
			if wide {
				feature = le.Uint16(body)
			} else if feature == math.MaxUint8 {
				feature = httpParamLeaf
			}
			tail := body[nodeSize-10:]
			node := httpParamNode{feature: feature, left: tail[0], right: tail[1], value: number(tail[2:])}
			body = body[nodeSize:]
			if !reached[j] || !valid(node.value) {
				return nil, invalid
			}
			if node.feature == httpParamLeaf {
				if node.left != 0 || node.right != 0 {
					return nil, invalid
				}
			} else {
				if int(node.feature) >= width {
					return nil, invalid
				}
				for _, child := range [2]uint8{node.left, node.right} {
					if int(child) <= j || int(child) >= count || reached[child] {
						return nil, invalid
					}
					reached[child] = true
				}
			}
			nodes[j] = node
		}
		m.trees[i] = nodes
	}
	if len(body) != 0 {
		return nil, invalid
	}
	return m, nil
}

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

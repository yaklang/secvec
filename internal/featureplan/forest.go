package featureplan

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
)

const Leaf = math.MaxUint16

// Forest allows the command and runtime to share all wire validations
// without retaining two copies of a model or exposing its internal nodes.
type Forest[N any] struct {
	Width                      int
	Bias, Weak, Decision, High float64
	Trees                      [][]N
}

// The caller fixes the wire layout before looking at the submitted
// header. Legacy files reserve byte 255 for a leaf. A wide forest can
// split on coordinate 255 and instead reserves uint16(65535).
func Decode[N any](data []byte, magic string, minWidth, maxWidth int, wide bool, newNode func(uint16, uint8, uint8, float64) N) (*Forest[N], error) {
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
	m := &Forest[N]{
		Width: width, Bias: number(body[12:]), Weak: number(body[20:]),
		Decision: number(body[28:]), High: number(body[36:]),
		Trees: make([][]N, n),
	}
	if !valid(m.Bias) || !valid(m.Weak) || !valid(m.Decision) || !valid(m.High) || m.Weak > m.Decision || m.Decision > m.High {
		return nil, invalid
	}
	body = body[header:]
	for i := range m.Trees {
		if len(body) == 0 {
			return nil, invalid
		}
		count := int(body[0])
		body = body[1:]
		if count == 0 || len(body) < nodeSize*count {
			return nil, invalid
		}
		nodes := make([]N, count)
		var reached [256]bool
		reached[0] = true
		for j := range nodes {
			feature := uint16(body[0])
			if wide {
				feature = le.Uint16(body)
			} else if feature == math.MaxUint8 {
				feature = Leaf
			}
			tail := body[nodeSize-10:]
			left, right, value := tail[0], tail[1], number(tail[2:])
			body = body[nodeSize:]
			if !reached[j] || !valid(value) {
				return nil, invalid
			}
			if feature == Leaf {
				if left != 0 || right != 0 {
					return nil, invalid
				}
			} else {
				if int(feature) >= width {
					return nil, invalid
				}
				for _, child := range [2]uint8{left, right} {
					if int(child) <= j || int(child) >= count || reached[child] {
						return nil, invalid
					}
					reached[child] = true
				}
			}
			nodes[j] = newNode(feature, left, right, value)
		}
		m.Trees[i] = nodes
	}
	if len(body) != 0 {
		return nil, invalid
	}
	return m, nil
}

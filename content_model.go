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

// ContentClass indexes an independent head. Classes can co-occur. A
// technical document may contain natural text, SQL and source code.
type ContentClass uint8

const (
	ContentNatural ContentClass = iota
	ContentShortText
	ContentDocument
	ContentMarkdown
	ContentSource
	ContentJavaScript
	ContentSQL
	ContentTemplate
	ContentHTML
	ContentConfig
	ContentLog
	ContentYAML
	ContentJSON
	ContentSerialized
	ContentXML
	ContentMinifiedJS
	ContentGraphQL
	ContentRegex
	ContentIdentifier
	ContentURL
	contentClassCount
)

func (k ContentClass) String() string {
	if k >= contentClassCount {
		return "unknown"
	}
	return [contentClassCount]string{
		"natural", "short_text", "document", "markdown", "source", "javascript", "sql",
		"template", "html", "config", "log", "yaml", "json", "serialized", "xml",
		"minified_js", "graphql", "regex", "identifier", "url",
	}[k]
}

// ContentScores reports relative strengths on the training distribution.
// Scores do not sum to one. A zero also represents an unsupported class.
// Use a protocol parser for validation and an independent risk decision.
type ContentScores [contentClassCount]float32

// ContentRevision selects classifier weights. It never changes the
// ContentVector layout or the public payload embedding.
type ContentRevision uint8

const (
	ContentV1              ContentRevision = 1 // Original release
	ContentV2              ContentRevision = 2 // Additional source and stricter split isolation
	DefaultContentRevision                 = ContentV2
)

// Scores classifies a vector without retaining or reading the input.
// The model uses only coordinates available on the compact scan path.
func (v *ContentVector) Scores() (ContentScores, error) {
	return v.ScoresAt(DefaultContentRevision)
}

// ScoresAt pins the weights for reproducible comparisons or migration.
func (v *ContentVector) ScoresAt(revision ContentRevision) (ContentScores, error) {
	if v == nil || !(v[0] > 0) {
		return ContentScores{}, errors.New("secvec: empty content vector")
	}
	for j, x := range v {
		if !(x >= -1.001 && x <= 1.001) || x < 0 && j != 31 && j != 93 {
			return ContentScores{}, errors.New("secvec: invalid content coordinate")
		}
	}
	m, _, err := revision.load()
	if err != nil {
		return ContentScores{}, err
	}
	return m.scores(v), nil
}

// These coordinates are identical with and without ContentMinBytes.
// Their order and the feature transforms below are part of SVCNT001.
var compactContent = [...]uint8{
	0, 1, 2, 3, 4, 8, 9, 16, 17, 18, 19, 20, 21, 22, 23, 24, 26, 29, 30,
	40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55,
	56, 57, 58, 59, 60, 61, 62, 63, 72, 73, 74, 75, 76, 77, 78, 79,
	80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91,
}

type contentModel struct {
	active  uint32
	bias    ContentScores
	weights [len(compactContent)][3]ContentScores
}

//go:embed assets/content.svc
var contentWeightsV1 []byte

//go:embed assets/content_v2.svc
var contentWeights []byte

var originalContent = sync.OnceValues(func() (*contentModel, error) { return decodeContent(contentWeightsV1) })
var defaultContent = sync.OnceValues(func() (*contentModel, error) { return decodeContent(contentWeights) })

// Return the exact bytes that identify the model in edge checkpoints.
func (r ContentRevision) load() (*contentModel, []byte, error) {
	switch r {
	case ContentV1:
		m, err := originalContent()
		return m, contentWeightsV1, err
	case ContentV2:
		m, err := defaultContent()
		return m, contentWeights, err
	default:
		return nil, nil, errors.New("secvec: unknown content model revision")
	}
}

func decodeContent(b []byte) (*contentModel, error) {
	return decodeContentLayout(b, "SVCNT001", compactContent[:])
}

func decodeContentLayout(b []byte, magic string, layout []uint8) (*contentModel, error) {
	invalid := errors.New("secvec: invalid content classifier")
	n := len(layout)
	const outputs = int(contentClassCount)
	size := 16 + n + 4*outputs*(1+n*3)
	le := binary.LittleEndian
	if n == 0 || n > len(compactContent) || len(b) != size+sha256.Size || string(b[:8]) != magic || int(le.Uint16(b[8:])) != n || int(le.Uint16(b[10:])) != outputs || !bytes.Equal(b[16:16+n], layout) {
		return nil, invalid
	}
	digest := sha256.Sum256(b[:size])
	mask := le.Uint32(b[12:])
	if !bytes.Equal(digest[:], b[size:]) || mask == 0 || mask>>outputs != 0 {
		return nil, invalid
	}
	m := &contentModel{active: mask}
	b = b[16+n : size]
	read := func(v *ContentScores) bool {
		for j := range v {
			x := math.Float32frombits(le.Uint32(b))
			if !(x >= -1e6 && x <= 1e6) {
				return false
			}
			v[j] = x
			b = b[4:]
		}
		return true
	}
	if !read(&m.bias) {
		return nil, invalid
	}
	for i := range layout {
		for j := range m.weights[i] {
			if !read(&m.weights[i][j]) {
				return nil, invalid
			}
		}
	}
	return m, nil
}

func (m *contentModel) scores(v *ContentVector) (out ContentScores) {
	return m.predict(v[:], compactContent[:])
}

func (m *contentModel) predict(v []float32, columns []uint8) (out ContentScores) {
	// Raw strength, saturation and presence all vanish at zero.
	// Accumulate across heads so a single sparse check serves all classes.
	out = m.bias
	n := len(columns)
	if columns == nil {
		n = len(v)
	}
	for i := 0; i < n; i++ {
		j := i
		if columns != nil {
			j = int(columns[i])
		}
		x := v[j]
		if x == 0 {
			continue
		}
		w := &m.weights[i]
		y := x / (x + .025)
		for j := range out {
			out[j] += w[0][j]*x + w[1][j]*y + w[2][j]
		}
	}
	for j, x := range out {
		if m.active>>j&1 == 0 {
			out[j] = 0
			continue
		}
		out[j] = float32(sigmoid64(float64(x)))
	}
	return
}

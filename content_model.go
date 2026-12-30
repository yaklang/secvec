package secvec

import (
	_ "embed"
	"errors"
	"sync"

	"github.com/yaklang/secvec/internal/featureplan"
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
var compactContent = featureplan.CompactColumns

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
	m := new(contentModel)
	mask, err := featureplan.DecodeContent(b, magic, layout, &m.bias, &m.weights)
	if err != nil {
		return nil, err
	}
	m.active = mask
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

// ContentClassifier is the immutable raw-content head for one revision.
// It uses the production transforms and never takes ownership of field text.
type ContentClassifier struct{ head *contentModel }

// ContentColumns returns an independent copy of the raw projection order.
func ContentColumns() [len(compactContent)]uint8 { return compactContent }

// Classifier selects an embedded raw model without changing the default.
func (r ContentRevision) Classifier() (ContentClassifier, error) {
	m, _, err := r.load()
	return ContentClassifier{head: m}, err
}

// DecodeContentClassifier checks the raw model layout, checksum, finite
// coefficients and column order. The caller can then reuse the input buffer.
func DecodeContentClassifier(data []byte) (ContentClassifier, error) {
	m, err := decodeContent(data)
	return ContentClassifier{head: m}, err
}

// ValidateNormalizedClassifier checks the independent normalized vocabulary.
// It deliberately rejects a raw content head.
func ValidateNormalizedClassifier(data []byte) error {
	_, err := decodeContentLayout(data, "SVCNM001", normalizedColumns[:])
	return err
}

// Project applies the classifier to an already validated raw vector. For
// caller-constructed vectors use ContentVector.ScoresAt to validate first.
func (m ContentClassifier) Project(v *ContentVector) ContentScores {
	if m.head == nil || v == nil {
		return ContentScores{}
	}
	return m.head.scores(v)
}

// Coefficients reports the bias and raw, saturation and presence terms for
// one active class in ContentColumns order. The returned weights are a copy.
func (m ContentClassifier) Coefficients(head ContentClass) (bias float32, weights [len(compactContent)][3]float32, active bool) {
	if m.head == nil || int(head) >= len(m.head.bias) || m.head.active>>head&1 == 0 {
		return
	}
	for i := range weights {
		for j := range weights[i] {
			weights[i][j] = m.head.weights[i][j][head]
		}
	}
	return m.head.bias[head], weights, true
}

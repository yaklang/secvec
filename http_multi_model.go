//go:build minirehs_regions

package secvec

import (
	_ "embed"
	"errors"
	"sync"

	"github.com/yaklang/minirehs/ragel"
)

// HTTPMultiModel classifies a request using a pooled global and local view.
// It is immutable and can be shared across workers. Its binary schema is
// distinct from HTTPParamModel, even when trained on related examples.
type HTTPMultiModel httpForest

//go:embed assets/http_multi.svhf
var embeddedHTTPMulti []byte

var defaultHTTPMulti = sync.OnceValues(func() (*HTTPMultiModel, error) {
	return DecodeHTTPMultiModel(embeddedHTTPMulti)
})

// DefaultHTTPMultiModel loads the independent opt-in request classifier.
func DefaultHTTPMultiModel() (*HTTPMultiModel, error) { return defaultHTTPMulti() }

// DecodeHTTPMultiModel accepts only SVHREQ01 trees for the pooled schema.
func DecodeHTTPMultiModel(data []byte) (*HTTPMultiModel, error) {
	const width = len(HTTPMultiVector{})
	model, err := decodeHTTPForest(data, "SVHREQ01", width, width)
	return (*HTTPMultiModel)(model), err
}

// DefaultHTTPMultiConfig returns the policy used for training and calibration.
// Changing its settings changes the distribution of the pooled local vector.
func DefaultHTTPMultiConfig() (HTTPMultiConfig, error) {
	ranker, err := DefaultHTTPRegionRanker()
	if err != nil {
		return HTTPMultiConfig{}, err
	}
	return HTTPMultiConfig{
		Limits:    ragel.RegionLimits{MaxRegions: 1024, MaxBytes: 128 << 10},
		Selection: ragel.RegionSelection{MinK: 2, MaxK: 32, ExpandAt: .05},
		Ranker:    ranker,
	}, nil
}

// HTTPMultiPrediction reports the request classifier's operating points.
// The score ranks evidence. The actual site prevalence can differ from
// that of the calibration sample.
type HTTPMultiPrediction struct {
	Score                    float64
	IsAttack, HighConfidence bool
}

// Predict consumes a pooled readout without accessing any HTTP bytes.
func (m *HTTPMultiModel) Predict(v *HTTPMultiVector) HTTPMultiPrediction {
	if m == nil || len(m.trees) == 0 || v == nil {
		return HTTPMultiPrediction{}
	}
	margin := (*httpForest)(m).margin(v[:])
	return HTTPMultiPrediction{Score: sigmoid64(margin), IsAttack: margin >= m.decision, HighConfidence: margin >= m.high}
}

// HTTPMultiResult separates the classifier output from a coverage warning.
// An incomplete negative needs independent handling by the caller.
type HTTPMultiResult struct {
	HTTPMultiReport
	Prediction HTTPMultiPrediction
	Incomplete bool
}

// AnalyzeInto parses and classifies a single request. Keep one workspace
// per worker. Consume Regions before changing raw or reusing the workspace.
func (m *HTTPMultiModel) AnalyzeInto(raw []byte, cfg HTTPMultiConfig, w *HTTPRegionWorkspace) (HTTPMultiResult, error) {
	if m == nil || len(m.trees) == 0 {
		return HTTPMultiResult{}, errors.New("secvec: missing HTTP multi-vector model")
	}
	r, err := EmbedHTTPMultiInto(raw, cfg, w)
	if err != nil {
		return HTTPMultiResult{}, err
	}
	return HTTPMultiResult{
		HTTPMultiReport: r,
		Prediction:      m.Predict(&r.Vector),
		Incomplete:      r.Regions.Stats.Incomplete || r.Regions.SelectionCapped,
	}, nil
}

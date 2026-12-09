package secvec

import (
	"encoding/json"
	"errors"
	"io"
	"math"
)

// WAFRequestModel is a binary ingress classifier with a calibrated decision
// threshold. A trained model can be shared by concurrent requests.
type WAFRequestModel struct {
	view            string
	native          *Model
	dimension       int
	weights         []float64
	trees           []wafTree
	bias, threshold float64
}

// Store shallow trees in breadth-first order. Each tree takes three comparisons.
type wafTree struct {
	features   [7]uint16
	thresholds [7]float32
	leaves     [8]float64
}

type wafTreeJSON struct {
	Features   []int     `json:"features"`
	Thresholds []float64 `json:"thresholds"`
	Leaves     []float64 `json:"leaves"`
}

func compileWAFTrees(doc []wafTreeJSON, dim int) ([]wafTree, error) {
	if len(doc) == 0 {
		return nil, errors.New("secvec: empty WAF tree ensemble")
	}
	result := make([]wafTree, len(doc))
	for i, t := range doc {
		if len(t.Features) != 7 || len(t.Thresholds) != 7 || len(t.Leaves) != 8 {
			return nil, errors.New("secvec: invalid WAF tree depth")
		}
		for j, f := range t.Features {
			if f < 0 || f >= dim {
				return nil, errors.New("secvec: WAF tree feature out of range")
			}
			result[i].features[j] = uint16(f)
			// The inputs are float32. Rounding a split down preserves exactly
			// the result of comparing its float32 input to the original float64.
			v := float32(t.Thresholds[j])
			if float64(v) > t.Thresholds[j] {
				v = math.Nextafter32(v, float32(math.Inf(-1)))
			}
			result[i].thresholds[j] = v
		}
		copy(result[i].leaves[:], t.Leaves)
	}
	return result, nil
}

// WAFVerdict contains the model's sigmoid score and the decision at its saved
// threshold. The distribution used for calibration is specific to the model.
type WAFVerdict struct {
	AttackProbability float64 `json:"attack_probability"`
	Anomalous         bool    `json:"anomalous"`
}

// DecodeWAFRequestModel loads a calibrated native, linear or depth-three boosted classifier.
func DecodeWAFRequestModel(r io.Reader) (*WAFRequestModel, error) {
	var doc struct {
		FeatureView          string        `json:"feature_view"`
		Native               []byte        `json:"svmodel"`
		ProbabilityThreshold *float64      `json:"attack_probability_threshold"`
		Format               string        `json:"format"`
		Dimension            int           `json:"dimension"`
		Weights              []float64     `json:"weights"`
		Intercept            *float64      `json:"intercept"`
		Threshold            *float64      `json:"logit_threshold"`
		Trees                []wafTreeJSON `json:"trees"`
	}
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return nil, err
	}
	view := doc.FeatureView
	if view == "waf_request_v1" {
		view = ""
	}
	valid := false
	switch view {
	case "":
		valid = ValidInputDim(doc.Dimension)
	case wafFastContent:
		valid = doc.Dimension == DimFastWAFRequest+DimWAFContent
	case wafRequestContent:
		valid = doc.Dimension == DimPVec2x+DimWAFContent
	case wafFastView:
		valid = doc.Dimension == DimFastWAFRequest
	case wafContentView:
		valid = doc.Dimension == DimWAFContent

	}
	if !valid || view != "" && doc.Format != "secvec-waf-boosted-v1" {
		return nil, errors.New("secvec: invalid WAF feature view or dimension")
	}
	if doc.Format == "secvec-waf-native-v1" {
		if doc.ProbabilityThreshold == nil || *doc.ProbabilityThreshold < 0 || *doc.ProbabilityThreshold > 1.000000001 ||
			len(doc.Weights) > 0 || len(doc.Trees) > 0 {
			return nil, errors.New("secvec: invalid WAF native profile")
		}
		m, err := DecodeModel(doc.Native)
		if err != nil {
			return nil, err
		}
		if m.InputDim != doc.Dimension || m.Space != SpaceFlow || len(m.Classes) != 2 {
			return nil, errors.New("secvec: incompatible WAF native model")
		}
		var normal, anomalous bool
		for _, c := range m.Classes {
			normal = normal || c.Meta.Name == "WAFNormalRequest" && !c.Meta.IsAttack
			anomalous = anomalous || c.Meta.Name == "WAFAnomalousRequest" && c.Meta.IsAttack
		}
		if !normal || !anomalous {
			return nil, errors.New("secvec: native model classes do not match the WAF request task")
		}
		return &WAFRequestModel{dimension: m.InputDim, native: m, threshold: *doc.ProbabilityThreshold}, nil
	}
	if doc.Intercept == nil || doc.Threshold == nil {
		return nil, errors.New("secvec: missing WAF model dimension, intercept or threshold")
	}
	m := &WAFRequestModel{view: view, dimension: doc.Dimension, bias: *doc.Intercept, threshold: *doc.Threshold}
	switch doc.Format {
	case "secvec-waf-linear-v1":
		if len(doc.Weights) != doc.Dimension || len(doc.Trees) != 0 {
			return nil, errors.New("secvec: invalid WAF linear head")
		}
		m.weights = doc.Weights
	case "secvec-waf-boosted-v1":
		if len(doc.Trees) == 0 || len(doc.Weights) != 0 {
			return nil, errors.New("secvec: invalid WAF boosted head")
		}
		var err error
		m.trees, err = compileWAFTrees(doc.Trees, doc.Dimension)
		if err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("secvec: unsupported WAF model format")
	}
	return m, nil
}

// Dimension returns the number of coordinates used by the trained head.
func (m *WAFRequestModel) Dimension() int { return m.dimension }

// PredictFeatures accepts a request vector with the model's feature layout.
// Named non-prefix views require the exact coordinate count and layout.
func (m *WAFRequestModel) PredictFeatures(v []float32) (WAFVerdict, error) {
	if m == nil || m.dimension == 0 {
		return WAFVerdict{}, errors.New("secvec: uninitialized WAF request model")
	}
	if len(v) < m.dimension || m.view != "" && len(v) != m.dimension {
		return WAFVerdict{}, errors.New("secvec: incompatible WAF feature vector dimension")
	}
	if m.native != nil || len(m.trees) > 0 {
		for _, x := range v[:m.dimension] {
			if math.IsNaN(float64(x)) || math.IsInf(float64(x), 0) {
				return WAFVerdict{}, errors.New("secvec: non-finite WAF feature")
			}
		}
	}
	if m.native != nil {
		p := float64(m.native.PredictFastSlice(v[:m.dimension]).AttackProb)
		return WAFVerdict{AttackProbability: p, Anomalous: p >= m.threshold}, nil
	}
	logit := m.logit(v)
	if math.IsNaN(logit) || math.IsInf(logit, 0) {
		return WAFVerdict{}, errors.New("secvec: non-finite WAF score")
	}
	return WAFVerdict{AttackProbability: wafProbability(logit), Anomalous: logit >= m.threshold}, nil
}

func wafProbability(logit float64) float64 { return 1 / (1 + math.Exp(-logit)) }

func (m *WAFRequestModel) logit(v []float32) float64 {
	logit := m.bias
	if len(m.trees) == 0 {
		for i, w := range m.weights {
			logit += w * float64(v[i])
		}
	} else {
		for i := range m.trees {
			t := &m.trees[i]
			slot := 1
			if v[t.features[0]] > t.thresholds[0] {
				slot = 2
			}
			next := slot*2 + 1
			if v[t.features[slot]] > t.thresholds[slot] {
				next++
			}
			leaf := (next - 3) * 2
			if v[t.features[next]] > t.thresholds[next] {
				leaf++
			}
			logit += t.leaves[leaf]
		}
	}
	return logit
}

// PredictRequest classifies one request using the pre-response fields available
// at a WAF. Models up to 128d skip computing the wide byte sketch.
func (m *WAFRequestModel) PredictRequest(method, target, contentType string, body []byte) (WAFVerdict, error) {
	if m == nil || m.dimension == 0 {
		return WAFVerdict{}, errors.New("secvec: uninitialized WAF request model")
	}
	if m.view == wafFastContent || m.view == wafRequestContent {
		t, media, err := wafRequestFields(method, target, contentType)
		if err != nil {
			return WAFVerdict{}, err
		}
		raw := wafRequestBytes(method, t, media, body)
		c := contentVector(t, body)
		var buf [DimPVec2x + DimWAFContent]float32
		if m.view == wafFastContent {
			f := fastWAFVector(method, t, media, body, raw)
			copy(buf[:], f[:])
		} else {
			v := EmbedRequest2x(raw)
			copy(buf[:], v[:])
		}
		copy(buf[m.dimension-DimWAFContent:], c[:])
		return m.PredictFeatures(buf[:m.dimension])
	}
	if m.view == wafContentView {
		v, err := EmbedWAFContent(method, target, contentType, body)
		if err != nil {
			return WAFVerdict{}, err
		}
		return m.PredictFeatures(v[:])
	}
	if m.view == wafFastView {
		v, err := EmbedFastWAFRequest(method, target, contentType, body)
		if err != nil {
			return WAFVerdict{}, err
		}
		return m.PredictFeatures(v[:])
	}
	if m.dimension <= DimPVec2x {
		v, err := EmbedWAFRequest2x(method, target, contentType, body)
		if err != nil {
			return WAFVerdict{}, err
		}
		return m.PredictFeatures(v[:])
	}
	v, err := EmbedWAFRequest4x(method, target, contentType, body)
	if err != nil {
		return WAFVerdict{}, err
	}
	return m.PredictFeatures(v[:])
}

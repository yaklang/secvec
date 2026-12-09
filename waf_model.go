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
	fastView        bool
	native          *Model
	dimension       int
	weights         []float64
	trees           []wafTree
	bias, threshold float64
}

// Store shallow trees in breadth-first order. Each tree takes three comparisons.
type wafTree struct {
	features   [7]int
	thresholds [7]float64
	leaves     [8]float64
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
		FeatureView          string    `json:"feature_view"`
		Native               []byte    `json:"svmodel"`
		ProbabilityThreshold *float64  `json:"attack_probability_threshold"`
		Format               string    `json:"format"`
		Dimension            int       `json:"dimension"`
		Weights              []float64 `json:"weights"`
		Intercept            *float64  `json:"intercept"`
		Threshold            *float64  `json:"logit_threshold"`
		Trees                []struct {
			Features   []int     `json:"features"`
			Thresholds []float64 `json:"thresholds"`
			Leaves     []float64 `json:"leaves"`
		} `json:"trees"`
	}
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return nil, err
	}
	fastView := doc.FeatureView == "waf-fast-v1"
	if fastView && (doc.Dimension != DimFastWAFRequest || doc.Format != "secvec-waf-boosted-v1") ||
		!fastView && (!ValidInputDim(doc.Dimension) || doc.FeatureView != "" && doc.FeatureView != "waf_request_v1") {
		return nil, errors.New("secvec: invalid WAF dimension")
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
	m := &WAFRequestModel{fastView: fastView, dimension: doc.Dimension, bias: *doc.Intercept, threshold: *doc.Threshold}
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
		for _, t := range doc.Trees {
			if len(t.Features) != 7 || len(t.Thresholds) != 7 || len(t.Leaves) != 8 {
				return nil, errors.New("secvec: invalid WAF tree depth")
			}
			for _, i := range t.Features {
				if i < 0 || i >= doc.Dimension {
					return nil, errors.New("secvec: WAF tree feature out of range")
				}
			}
			m.trees = append(m.trees, wafTree{[7]int(t.Features), [7]float64(t.Thresholds), [8]float64(t.Leaves)})
		}
	default:
		return nil, errors.New("secvec: unsupported WAF model format")
	}
	return m, nil
}

// Dimension returns the number of coordinates used by the trained head.
func (m *WAFRequestModel) Dimension() int { return m.dimension }

// PredictFeatures accepts a request vector with the model's feature layout.
// A fast-view model requires exactly the 80 coordinates of EmbedFastWAFRequest.
func (m *WAFRequestModel) PredictFeatures(v []float32) (WAFVerdict, error) {
	if m == nil || m.dimension == 0 {
		return WAFVerdict{}, errors.New("secvec: uninitialized WAF request model")
	}
	if len(v) < m.dimension || m.fastView && len(v) != m.dimension {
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
	logit := m.bias
	if len(m.trees) == 0 {
		for i, w := range m.weights {
			logit += w * float64(v[i])
		}
	} else {
		for i := range m.trees {
			t := &m.trees[i]
			slot := 0
			for level := 0; level < 3; level++ {
				right := float64(v[t.features[slot]]) > t.thresholds[slot]
				slot = 2*slot + 1
				if right {
					slot++
				}
			}
			logit += t.leaves[slot-7]
		}
	}
	if math.IsNaN(logit) || math.IsInf(logit, 0) {
		return WAFVerdict{}, errors.New("secvec: non-finite WAF score")
	}
	return WAFVerdict{AttackProbability: 1 / (1 + math.Exp(-logit)), Anomalous: logit >= m.threshold}, nil
}

// PredictRequest classifies one request using the pre-response fields available
// at a WAF. Models up to 128d skip computing the wide byte sketch.
func (m *WAFRequestModel) PredictRequest(method, target, contentType string, body []byte) (WAFVerdict, error) {
	if m == nil || m.dimension == 0 {
		return WAFVerdict{}, errors.New("secvec: uninitialized WAF request model")
	}
	if m.fastView {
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

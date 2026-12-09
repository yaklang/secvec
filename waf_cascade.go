package secvec

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

// WAFCascade uses a fast byte-sketch gate and applies the native request model
// only to requests above the gate threshold. Both thresholds are fixed at load time.
type WAFCascade struct {
	gate, confirm *WAFRequestModel
}

// WAFCascadeVerdict exposes whether the deeper classifier was evaluated.
// RequestProbability is populated only when Escalated is true.
type WAFCascadeVerdict struct {
	Anomalous          bool    `json:"anomalous"`
	Escalated          bool    `json:"escalated"`
	GateProbability    float64 `json:"gate_probability"`
	RequestProbability float64 `json:"request_probability,omitempty"`
}

// DecodeWAFCascade loads a self-contained pair of trained request models.
func DecodeWAFCascade(r io.Reader) (*WAFCascade, error) {
	var doc struct {
		Format  string          `json:"format"`
		Gate    json.RawMessage `json:"gate"`
		Confirm json.RawMessage `json:"confirm"`
	}
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return nil, err
	}
	if doc.Format != "secvec-waf-cascade-v1" {
		return nil, errors.New("secvec: unsupported WAF cascade")
	}
	gate, err := DecodeWAFRequestModel(bytes.NewReader(doc.Gate))
	if err != nil {
		return nil, err
	}
	confirm, err := DecodeWAFRequestModel(bytes.NewReader(doc.Confirm))
	if err != nil {
		return nil, err
	}
	if !gate.fastView || confirm.native == nil {
		return nil, errors.New("secvec: incompatible WAF cascade stages")
	}
	return &WAFCascade{gate, confirm}, nil
}

// PredictRequest classifies one request without batching or external lookups.
func (m *WAFCascade) PredictRequest(method, target, contentType string, body []byte) (WAFCascadeVerdict, error) {
	if m == nil || m.gate == nil || m.confirm == nil {
		return WAFCascadeVerdict{}, errors.New("secvec: uninitialized WAF cascade")
	}
	g, err := m.gate.PredictRequest(method, target, contentType, body)
	if err != nil {
		return WAFCascadeVerdict{}, err
	}
	v := WAFCascadeVerdict{GateProbability: g.AttackProbability, Escalated: g.Anomalous}
	if !g.Anomalous {
		return v, nil
	}
	p, err := m.confirm.PredictRequest(method, target, contentType, body)
	if err != nil {
		return WAFCascadeVerdict{}, err
	}
	v.RequestProbability = p.AttackProbability
	v.Anomalous = p.Anomalous
	return v, nil
}

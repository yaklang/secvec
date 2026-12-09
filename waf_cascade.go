package secvec

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

// WAFCascade evaluates a calibrated ingress profile. Loaded models are immutable.
type WAFCascade struct {
	gate, confirm, family, fastAccept, confirmBoost *WAFRequestModel
	ordinary, fastReject                            float64
	recall                                          *wafRecall
}

// WAFCascadeVerdict exposes whether the second stage ran. GateProbability is
// the original fast gate score, including when content decides the result.
type WAFCascadeVerdict struct {
	Anomalous          bool    `json:"anomalous"`
	Escalated          bool    `json:"escalated"`
	GateProbability    float64 `json:"gate_probability"`
	RequestProbability float64 `json:"request_probability,omitempty"`
}

// DecodeWAFCascade loads a versioned ingress profile and checks its stage layouts.
func DecodeWAFCascade(r io.Reader) (*WAFCascade, error) {
	var doc struct {
		Format       string          `json:"format"`
		Recall       *wafRecallJSON  `json:"recall"`
		Gate         json.RawMessage `json:"gate"`
		Confirm      json.RawMessage `json:"confirm"`
		Family       json.RawMessage `json:"family"`
		FastReject   *float64        `json:"fast_reject_logit"`
		Ordinary     *float64        `json:"ordinary_probability_threshold"`
		FastAccept   json.RawMessage `json:"fast_accept"`
		ConfirmBoost json.RawMessage `json:"confirm_boost"`
	}
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return nil, err
	}
	if doc.Format != "secvec-waf-cascade-v1" && doc.Format != "secvec-waf-cascade-v2" && doc.Format != "secvec-waf-cascade-v3" {
		return nil, errors.New("secvec: unsupported WAF cascade")
	}
	if (doc.Format == "secvec-waf-cascade-v3") != (doc.Recall != nil) {
		return nil, errors.New("secvec: WAF recall profile version mismatch")
	}
	gate, err := DecodeWAFRequestModel(bytes.NewReader(doc.Gate))
	if err != nil {
		return nil, err
	}
	confirm, err := DecodeWAFRequestModel(bytes.NewReader(doc.Confirm))
	if err != nil {
		return nil, err
	}
	m := &WAFCascade{gate: gate, confirm: confirm}
	if doc.Format == "secvec-waf-cascade-v1" {
		if gate.view != wafFastView || confirm.native == nil || len(doc.Family) != 0 || doc.Ordinary != nil || len(doc.FastAccept) != 0 || len(doc.ConfirmBoost) != 0 || doc.FastReject != nil {
			return nil, errors.New("secvec: incompatible WAF cascade stages")
		}
		return m, nil
	}
	family, err := DecodeWAFRequestModel(bytes.NewReader(doc.Family))
	if err != nil {
		return nil, err
	}
	if family.view != wafContentView || gate.view != wafFastView || confirm.native == nil || confirm.dimension != DimPVec2x ||
		doc.Ordinary == nil || *doc.Ordinary < confirm.threshold || *doc.Ordinary > 1.000000001 {
		return nil, errors.New("secvec: incompatible WAF content cascade")
	}
	fast, err := DecodeWAFRequestModel(bytes.NewReader(doc.FastAccept))
	if err != nil {
		return nil, err
	}
	boost, err := DecodeWAFRequestModel(bytes.NewReader(doc.ConfirmBoost))
	if err != nil {
		return nil, err
	}
	if fast.view != wafFastContent || boost.view != wafRequestContent || doc.FastReject == nil || *doc.FastReject > fast.threshold {
		return nil, errors.New("secvec: incompatible auxiliary WAF heads")
	}
	if doc.Recall != nil {
		m.recall, err = compileWAFRecall(doc.Recall)
		if err != nil {
			return nil, err
		}
		if m.recall.nativeFloor > *doc.Ordinary {
			return nil, errors.New("secvec: invalid WAF recovery threshold")
		}
	}
	m.fastReject = *doc.FastReject
	m.family, m.ordinary, m.fastAccept, m.confirmBoost = family, *doc.Ordinary, fast, boost
	return m, nil
}

// PredictRequest classifies one request synchronously, using only pre-response fields.
func (m *WAFCascade) PredictRequest(method, target, contentType string, body []byte) (WAFCascadeVerdict, error) {
	if m == nil || m.gate == nil || m.confirm == nil {
		return WAFCascadeVerdict{}, errors.New("secvec: uninitialized WAF cascade")
	}
	if m.family != nil {
		target, media, err := wafRequestFields(method, target, contentType)
		if err != nil {
			return WAFCascadeVerdict{}, err
		}
		raw := wafRequestBytes(method, target, media, body)
		fast := fastWAFVector(method, target, media, body, raw)
		q := m.gate.logit(fast[:])
		v := WAFCascadeVerdict{GateProbability: wafProbability(q)}
		opened := q >= m.gate.threshold
		var c [DimWAFContent]float32
		var fastScore float64
		if opened {
			c = contentVector(target, body)
			if m.family.logit(c[:]) >= m.family.threshold {
				v.Anomalous = true
				return v, nil
			}
			var fastContent [DimFastWAFRequest + DimWAFContent]float32
			copy(fastContent[:], fast[:])
			copy(fastContent[DimFastWAFRequest:], c[:])
			fastScore = m.fastAccept.logit(fastContent[:])
			if fastScore >= m.fastAccept.threshold {
				v.Anomalous = true
				return v, nil
			}
		}
		var recall wafRecallContext
		if m.recall != nil {
			recall = m.recall.inspect(target, body)
			if recall.markup || recall.layout && m.recall.agrees(target, body, &fast, &c, opened, &recall.shape, m.recall.layout) {
				v.Anomalous = true
				return v, nil
			}
		}
		if !opened || fastScore < m.fastReject {
			return v, nil
		}
		cutoff := m.ordinary
		if corroboratedWAFContent(&c) {
			cutoff = m.confirm.threshold
		}
		if recall.layout {
			cutoff = min(cutoff, m.recall.nativeFloor)
		}
		request := EmbedRequest2x(raw)
		p := float64(m.confirm.native.PredictFastSlice(request[:]).AttackProb)
		v.Escalated, v.Anomalous, v.RequestProbability = true, p >= cutoff, p
		if !v.Anomalous && recall.conditional && p >= m.recall.nativeFloor {
			v.Anomalous = m.recall.agrees(target, body, &fast, &c, true, &recall.shape, m.recall.rescue)
		}
		if !v.Anomalous {
			var full [DimPVec2x + DimWAFContent]float32
			copy(full[:], request[:])
			copy(full[DimPVec2x:], c[:])
			v.Anomalous = m.confirmBoost.logit(full[:]) >= m.confirmBoost.threshold
		}
		return v, nil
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

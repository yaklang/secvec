package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"math/bits"

	sv "github.com/yaklang/secvec"
	"github.com/yaklang/secvec/internal/offline"
)

type payloadLane struct {
	m      *sv.Model
	rank   *sv.PayloadSemanticRankModel
	w      sv.PayloadWorker
	pooled bool
}

func modelFile(path string) ([]byte, string, error) {
	b, err := offline.ReadRanker(path)
	if err != nil {
		return nil, "", err
	}
	if len(b) > 4<<20 {
		return nil, "", errors.New("rank model exceeds byte budget")
	}
	return b, fmt.Sprintf("%x", sha256.Sum256(b)), nil
}

func configure(s settings) (setup, error) {
	var rank *sv.PayloadSemanticRankModel
	hashes := make(map[string]string)
	if s.semantic != "" {
		b, h, err := modelFile(s.semantic)
		if err != nil {
			return setup{}, err
		}
		rank, err = sv.DecodePayloadSemanticRankModel(b)
		if err != nil {
			return setup{}, err
		}
		hashes["semantic"] = h
	}
	switch s.Mode {
	case "payload", "payload-pooled", "semantic":
		m, err := sv.DefaultPayloadModel()
		if err != nil {
			return setup{}, err
		}
		hashes["payload"], err = nativeHash(m)
		if err != nil {
			return setup{}, err
		}
		return setup{makeLane: func() (lane, error) {
			return &payloadLane{m: m, rank: rank, pooled: s.Mode == "payload-pooled"}, nil
		}, hashes: hashes}, nil
	case "http", "shadow", "http-semantic":
		return configureHTTP(s, hashes, rank)
	default:
		return setup{}, errors.New("unknown benchmark mode")
	}
}

func (w *payloadLane) close() error { return w.w.Close() }
func (w *payloadLane) detect(b []byte) (observation, error) {
	if w.rank == nil {
		var v sv.PayloadDetection
		var err error
		if w.pooled {
			v, err = w.m.DetectPayload(b)
		} else {
			v, err = w.w.Detect(w.m, b)
		}
		return native(v), err
	}
	r, q, err := w.w.DetectSemanticResult(w.m, b, w.rank)
	return observation{
		Alert: r.Alert, Review: r.Review, Incomplete: !r.Coverage.Complete, Segments: r.Coverage.Segments, Payload: r.Coverage.PayloadBytes,
		Family: r.Family, Source: r.Attribution, Score: r.RiskScore, Index: r.Evidence.Segment, Start: r.Evidence.Start, End: r.Evidence.End,
		Support: q.Support, Confirmation: q.Confirmation, Expression: q.Expression, Available: q.Available, Terminals: bits.OnesCount8(uint8(q.Terminal)),
		Flags: uint64(q.Candidates) | uint64(q.Terminal)<<8 | uint64(q.Limited)<<16 | uint64(r.Uncertainty)<<24,
	}, err
}

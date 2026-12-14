package secvec

import (
	"errors"

	"github.com/yaklang/minirehs/ragel"
)

// SVPRNK01 addresses the first 88 lexical coordinates followed by the
// entire SequenceVersion v1 projection. A sparse model can select any
// subset without changing legacy vector coordinates or the wire schema.
const payloadRankWidth = 88 + len(SequenceVector{})

// PayloadRankModel is an immutable, optional binary ranking forest.
// Train on the winning segment of each document with the same base
// classifier used for inference. Changing that classifier can change
// segment selection, even when the vector dimensions are the same.
type PayloadRankModel struct{ forest *httpForest }

// DecodePayloadRankModel loads a separately trained SVPRNK01 forest.
// The checksum verifies integrity. Only load artifacts from trusted
// sources. There is no default ranker or implicit decision override.
func DecodePayloadRankModel(data []byte) (*PayloadRankModel, error) {
	f, err := decodeHTTPForest(data, "SVPRNK01", payloadRankWidth, payloadRankWidth)
	if err != nil {
		return nil, errors.New("secvec: invalid payload ranking model")
	}
	return &PayloadRankModel{forest: f}, nil
}

// PayloadRank reports auxiliary evidence for the segment selected by
// PayloadDetection. Offset and Length describe its full raw extent.
// Margin is the sum of the bias and tree leaves. Score is its sigmoid,
// a ranking statistic without an assumed deployment prevalence.
// Band counts the model's three ordered cuts met or exceeded by Margin.
// Check Available before interpreting any score. Limited counts segments
// with incomplete optional syntax, including non-winning segments.
type PayloadRank struct {
	Available     bool    `json:"available"`
	Index         int     `json:"index"`
	Offset        int     `json:"offset"`
	Length        int     `json:"length"`
	Limited       int     `json:"limited"`
	WinnerLimited bool    `json:"winner_limited"`
	Margin        float64 `json:"margin"`
	Score         float64 `json:"score"`
	Band          uint8   `json:"band"`
}

// DetectPayloadWithRank observes the same single pass and returns the
// ordinary decision unchanged. Only the winning segment is scored. A
// limited ranking may describe a prefix. It cannot establish the absence
// of risk. Empty input is incomplete and has no auxiliary score.
func (m *Model) DetectPayloadWithRank(raw []byte, ranker *PayloadRankModel) (PayloadDetection, PayloadRank, error) {
	if ranker == nil || ranker.forest == nil {
		return PayloadDetection{Review: true, Incomplete: true}, PayloadRank{}, errors.New("secvec: payload ranking model required")
	}
	var candidates payloadRankCandidates
	o := payloadStructureObserver{
		options: payloadRankOptions(),
		rank:    &candidates,
	}
	r, err := m.detectPayload(raw, ContentOff, nil, nil, &o)
	if err != nil || r.Incomplete || r.Segments == 0 {
		return r, PayloadRank{}, err
	}
	aux, err := candidates.score(r.Evidence.Index, ranker.forest)
	return r, aux, err
}

type payloadRankSegment struct {
	index, offset, length int
	limited               bool
	syntax                DetectionSyntax
	x                     [payloadRankWidth]float32
}

// The document's interpretation can change after the current segment.
// Keep a snapshot for each still-possible winner. Each snapshot owns
// its coordinates, independent of the number of segments seen.
type payloadRankCandidates struct {
	plain, source payloadRankSegment
	current       payloadRankSegment
	limited       int
}

func (p *payloadRankCandidates) observe(index int, s *PayloadStructure) {
	q := &p.current
	q.index, q.offset, q.length = index, s.Offset, s.Length
	q.syntax = detectionSyntax(&s.Structure)
	q.limited = q.syntax.Limited
	if q.limited {
		p.limited++
	}
	copy(q.x[:88], s.Lexical[:88])
	copy(q.x[88:], s.Structure.Sequence[:])
}

func (p *payloadRankCandidates) retain(doc *payloadDocument) {
	if doc.plain.result.Evidence.Index == p.current.index {
		p.plain = p.current
	}
	if doc.source.result.Evidence.Index == p.current.index {
		p.source = p.current
	}
}

func payloadRankOptions() ragel.SyntaxOptions {
	return ragel.SyntaxOptions{Languages: ragel.SyntaxAll, IncludeBase64: true, Sequence: true}
}

func (p *payloadRankCandidates) winner(winner int) *payloadRankSegment {
	q := &p.current
	if q.index != winner {
		q = &p.plain
		if q.index != winner {
			q = &p.source
		}
	}
	if q.index != winner || q.length <= 0 {
		return nil
	}
	return q
}

func (p *payloadRankCandidates) score(winner int, forest *httpForest) (PayloadRank, error) {
	q := p.winner(winner)
	if q == nil || q.x[88+92] != 1 {
		return PayloadRank{}, errors.New("secvec: missing payload rank observation")
	}
	x := forest.margin(q.x[:])
	r := PayloadRank{Available: true, Index: winner, Offset: q.offset, Length: q.length, Limited: p.limited, WinnerLimited: q.limited, Margin: x, Score: sigmoid64(x)}
	for _, limit := range [...]float64{forest.weak, forest.decision, forest.high} {
		if x >= limit {
			r.Band++
		}
	}
	return r, nil
}

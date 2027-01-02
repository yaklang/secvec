package secvec

import (
	"errors"
	"slices"

	"github.com/yaklang/minirehs/ragel"
)

// SVPRNK01 addresses the first 88 lexical coordinates followed by the
// entire SequenceVersion v1 projection. A sparse model can select any
// subset without changing legacy vector coordinates or the wire schema.
const payloadRankWidth = 88 + len(SequenceVector{})

// SVPRNK02 retains the entire previous coordinate space and appends
// raw element relations (Markup[4:36]) and SQL roles (SQLRoles[:32]).
// Availability markers stay out of the classifier.
const payloadRoleWidth = payloadRankWidth + 32 + 32

// PayloadRankModel is an immutable, optional binary ranking forest.
// Train on the winning segment of each document with the same base
// classifier used for inference. Changing that classifier can change
// segment selection, even when the vector dimensions are the same.
type PayloadRankModel struct{ forests []*rankForest }

// DecodePayloadRankModel loads a separately trained SVPRNK01 forest or
// an SVPRNK02 ensemble. The latter contains a little-endian uint32 count
// (1, 3 or 5), that many uint32 length-prefixed SVPROL01 forests and
// a SHA-256 of the preceding bytes. All replicas score the same winner.
// The checksum verifies integrity. Only load artifacts from trusted
// sources. There is no default ranker or implicit decision override.
func DecodePayloadRankModel(data []byte) (*PayloadRankModel, error) {
	invalid := errors.New("secvec: invalid payload ranking model")
	if len(data) >= 8 && string(data[:8]) == "SVPRNK02" {
		b, n := rankHeader(data, "SVPRNK02")
		if n == 0 {
			return nil, invalid
		}
		m := &PayloadRankModel{forests: make([]*rankForest, n)}
		for i := range m.forests {
			f := b.next("SVPROL01", payloadRoleWidth)
			if f == nil {
				return nil, invalid
			}
			m.forests[i] = compileRankForest(f)
		}
		if len(b) != 0 {
			return nil, invalid
		}
		return m, nil
	}
	f, err := decodeHTTPForest(data, "SVPRNK01", payloadRankWidth, payloadRankWidth)
	if err != nil {
		return nil, invalid
	}
	return &PayloadRankModel{forests: []*rankForest{compileRankForest(f)}}, nil
}

// PayloadRank reports auxiliary evidence for the segment selected by
// PayloadDetection. Offset and Length describe its full raw extent.
// Margin is the median of each forest's bias plus its tree leaves.
// Score is the sigmoid of that margin,
// a ranking statistic without an assumed deployment prevalence.
// Band counts the three ordered cuts met by a majority of forests.
// Each forest compares its own margin to its own cuts before voting.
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
	if ranker == nil || len(ranker.forests) == 0 {
		return PayloadDetection{Review: true, Incomplete: true}, PayloadRank{}, errors.New("secvec: payload ranking model required")
	}
	var candidates PayloadRankSelection
	o := payloadStructureObserver{
		options: ranker.SyntaxOptions(),
		rank:    &candidates,
	}
	r, err := m.detectPayload(raw, ContentOff, nil, nil, &o)
	if err != nil || r.Incomplete || r.Segments == 0 {
		return r, PayloadRank{}, err
	}
	aux, err := candidates.Score(r.Evidence.Index, ranker)
	return r, aux, err
}

type payloadRankSegment struct {
	index, offset, length int
	limited, roles        bool
	syntax                DetectionSyntax
	x                     [payloadRoleWidth]float32
}

// PayloadRankSelection owns the projected coordinates of the most recent
// segment and up to two provisional document winners. Its zero value starts
// a new document. Use a separate selection per concurrent document.
type PayloadRankSelection struct {
	plain, source payloadRankSegment
	current       payloadRankSegment
	limited       int
}

// Reset drops all candidates and coverage counters between documents.
func (p *PayloadRankSelection) Reset() { *p = PayloadRankSelection{} }

// Observe records the next segment from DetectPayloadWithStructure. Use
// increasing zero-based indices and the rank model's SyntaxOptions. A
// missing segment cannot be scored. The input is not retained.
func (p *PayloadRankSelection) Observe(index int, s *PayloadStructure) {
	if s == nil || index < 0 {
		p.current = payloadRankSegment{}
		return
	}
	q := &p.current
	q.index, q.offset, q.length = index, s.Offset, s.Length
	q.syntax = detectionSyntax(&s.Structure)
	q.roles = s.Structure.Markup[0] == 1 && s.Structure.SQLRoles[32] == 1
	if q.roles {
		copy(q.x[payloadRankWidth:], s.Structure.Markup[4:MarkupWidth])
		copy(q.x[payloadRankWidth+32:], s.Structure.SQLRoles[:32])
		q.syntax.Limited = q.syntax.Limited || s.Structure.Markup[1] != 0 || s.Structure.SQLRoles[33] != 0
	}
	q.limited = q.syntax.Limited
	if q.limited {
		p.limited++
	}
	copy(q.x[:88], s.Lexical[:88])
	copy(q.x[88:payloadRankWidth], s.Structure.Sequence[:])
}

// Retain snapshots the current segment if it wins either interpretation.
// A negative index means no new winner for that interpretation.
func (p *PayloadRankSelection) Retain(plain, source int) {
	if plain == p.current.index {
		p.plain = p.current
	}
	if source == p.current.index {
		p.source = p.current
	}
}

// SyntaxOptions returns the projections required by this model. A nil
// or uninitialized model requests no syntax and cannot score a segment.
func (m *PayloadRankModel) SyntaxOptions() ragel.SyntaxOptions {
	if m == nil || len(m.forests) == 0 {
		return ragel.SyntaxOptions{}
	}
	o := ragel.SyntaxOptions{Languages: ragel.SyntaxAll, IncludeBase64: true, Sequence: true}
	if m.forests[0].width == payloadRoleWidth {
		o.InnerLanguages = ragel.SyntaxAll
		o.MarkupRelations, o.SQLRelations = true, true
	}
	return o
}

func (p *PayloadRankSelection) winner(winner int) *payloadRankSegment {
	// Index zero is a valid segment and also the zero value of an
	// unfilled slot. Check each slot's length before matching its index.
	for _, q := range [...]*payloadRankSegment{&p.current, &p.plain, &p.source} {
		if q.index == winner && q.length > 0 {
			return q
		}
	}
	return nil
}

// Score reads only the stored coordinates of the selected segment. Missing
// observations and invalid models produce an error and no ranking. Score
// never changes the underlying detection or interprets the original text.
func (p *PayloadRankSelection) Score(winner int, model *PayloadRankModel) (PayloadRank, error) {
	if model == nil || len(model.forests) == 0 {
		return PayloadRank{}, errors.New("secvec: payload ranking model required")
	}
	q := p.winner(winner)
	if q == nil || q.x[88+92] != 1 || model.forests[0].width == payloadRoleWidth && !q.roles {
		return PayloadRank{}, errors.New("secvec: missing payload rank observation")
	}
	var margins [maxRankReplicas]float64
	var bands [maxRankReplicas]uint8
	var k rankKeys
	k.encode(q.x[:])
	for i, f := range model.forests {
		margins[i] = f.score(q.x[:f.width], &k)
		for _, limit := range [...]float64{f.weak, f.decision, f.high} {
			if margins[i] >= limit {
				bands[i]++
			}
		}
	}
	n := len(model.forests)
	slices.Sort(margins[:n])
	slices.Sort(bands[:n])
	x := margins[n/2]
	r := PayloadRank{Available: true, Index: winner, Offset: q.offset, Length: q.length, Limited: p.limited, WinnerLimited: q.limited, Margin: x, Score: sigmoid64(x), Band: bands[n/2]}
	return r, nil
}

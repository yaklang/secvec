package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// Serialization metadata is consumed by the detector even when a
// stronger primitive has already saturated the vector coordinate.
func (w *segmentWitness) record(tr ragel.TrackKind, record vecplan.RecordEvidence) bool {
	if record.Condition == vecplan.AbsentRecord {
		return false
	}
	m := classicalInspectMatch{serialized: SerializedContentFlags(record.Formats)}
	switch record.Condition {
	case vecplan.CompleteRecord:
		m.serialState = serialStateVerifiedBenign
	case vecplan.OpaqueRecord:
		m.serialState = serialStateUnknown
	case vecplan.BrokenRecord:
		m.serialState = serialStateIncomplete
	case vecplan.ActiveRecord:
		m.serialState = serialStateConfirmedThreat
		m.isThreat = true
		m.family = ClassDeserialization
		m.behavior = clsBehDeser
		m.chain = record.Rule
		switch record.Codec {
		case ragel.RecordGzip:
			m.chain = "gzip_" + m.chain
		case ragel.RecordZlib:
			m.chain = "zlib_" + m.chain
		}
		if record.Encoded {
			m.chain = "b64_" + m.chain
		}
	}
	w.commitClass(tr, m)
	return m.isThreat
}

func (w *segmentWitness) commitClass(tr ragel.TrackKind, m classicalInspectMatch) bool {
	dst, active := &w.raw, &w.rawOK
	if tr == ragel.TrackDecoded {
		dst, active = &w.decoded, &w.decodedOK
	}
	m.serialized |= dst.serialized
	m.serialState = mergeSerializationState(m.serialState, dst.serialState)
	*dst, *active = m, m.isThreat
	return false
}

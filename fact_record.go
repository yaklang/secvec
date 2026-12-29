package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

func (w *segmentWitness) record(tr ragel.TrackKind, record vecplan.RecordKind) bool {
	m := classicalInspectMatch{family: ClassDeserialization, serialState: serialStateConfirmedThreat, isThreat: true}
	switch record {
	case vecplan.JavaRecord:
		m.serialized = SerializedJavaNative
	case vecplan.CLRRecord:
		m.serialized = SerializedDotNet
	case vecplan.PythonRecord:
		m.serialized = SerializedPythonPickle
	case vecplan.RubyRecord:
		m.serialized = SerializedRubyMarshal
	default:
		return true
	}
	return w.commitClass(tr, m)
}
func (w *segmentWitness) commitClass(tr ragel.TrackKind, m classicalInspectMatch) bool {
	if tr == ragel.TrackRaw {
		w.raw, w.rawOK = m, true
	} else {
		w.decoded, w.decodedOK = m, true
	}
	return false
}

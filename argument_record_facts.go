//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

var argumentRecordShapes = func() *ragel.TrackClassifier {
	p, err := vecplan.ArgumentRecordShapes()
	if err != nil {
		panic(err)
	}
	return p
}()

// The label is a distinct derived occurrence. Neither parent cache slot
// is a destination for the decoded record.
type argumentRecordLabels struct {
	forms           uint64
	record          ragel.RecordViewFacts
	known           bool
	source, decoded int
}

func declareArgumentRecord(b *ragel.Builder) error {
	if err := b.ObserveRecords(recordForms); err != nil {
		return err
	}
	return b.ObserveClassifier(argumentRecordShapes)
}

// A malformed transfer has a known rejection. An exhausted transfer
// budget cannot prove absence. Only a valid, nonempty derived occurrence
// needs a record subscription.
func (l *argumentRecordLabels) acceptTransfer(width int, f ragel.TransferFacts) bool {
	*l = argumentRecordLabels{source: width}
	if f.Status != 0 || f.Written < 2 || width < 12 {
		l.known = f.Status&ragel.Overflow == 0
		return false
	}
	l.decoded = f.Written
	return true
}

func (l *argumentRecordLabels) capture(width int, r ragel.RecordViewFacts, classes uint64, committed bool) {
	if width != l.decoded || l.decoded == 0 {
		l.known = false
		return
	}
	l.known = committed
	l.forms, l.record = classes, r
}

func (l argumentRecordLabels) recordLabels() (argument, cookie, admission, header, known bool) {
	known = l.known
	if !known || !l.record.Checked || l.record.SuspiciousSpan || l.record.RootArray || l.source < 12 {
		return
	}
	argument = l.record.AcceptedProfiles&1 != 0
	cookie = l.record.AcceptedProfiles&2 != 0 && l.forms&1 != 0
	header = cookie && l.decoded >= 10 && l.forms&2 != 0
	admission = header && !l.record.HasRootScalar
	return
}

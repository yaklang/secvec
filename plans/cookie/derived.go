package cookieplan

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// The Cookie framer owns the wire spelling. Only the independent
// normalized track subscribes to these terminal and prefix classes.
// The active grammar excludes the protocol separator and object parser.
const (
	decPadded uint64 = 1 << iota
	decSensor
	decExcluded
	decSerial
	decMagic
	decEscape
	decHex
	decQuartet
	decInteriorPercent
)

// The last prefix detects a percent with a complete following pair.
// Merge it into the existing transfer DFA rather than running a second
// machine over every emitted byte of a decoded field.
var fieldDecodedClasses = func() *ragel.TrackClassifier {
	core, err := fieldplan.CompileWireForms(PaddingPattern, SensorPattern, ExcludedPattern,
		SerialPattern, OtherPattern, EscapePattern, `[^%]*%[\x00-\x7f]{2}`).WithOutputs(
		decPadded, decSensor, decExcluded, decSerial, decMagic, decEscape, decInteriorPercent)
	if err != nil {
		panic(err)
	}
	start, err := fieldplan.ScalarTransfers().CompilePrefix(ragel.TransferPrefix{Hex: decHex, Base64: decQuartet}, 512)
	if err != nil {
		panic(err)
	}
	both, err := ragel.JoinASCIIClassifiers(core, start, 1024)
	if err != nil {
		panic(err)
	}
	p, err := ragel.CompileTrackClassifier(both, ragel.TrackMaskDecoded, decExcluded|decSerial|decMagic|decEscape|decHex|decQuartet|decInteriorPercent)
	if err != nil {
		panic(err)
	}
	return p
}()

var cookieDecodedPosition = func() ragel.TrackWindow {
	p, err := ragel.CompileFieldWindows(ragel.FieldWindow{Start: 257, Width: 1, Classifier: PositionForm()})
	if err != nil {
		panic(err)
	}
	return ragel.TrackWindow{Windows: p, Tracks: ragel.TrackMaskDecoded, MinBytes: 263}
}()

// DeclareDerived binds the independent, decoded view. The window is
// bounded and has an explicit minimum input length.
func DeclareDerived(b *ragel.Builder) error {
	if err := b.ObserveClassifier(fieldDecodedClasses); err != nil {
		return err
	}
	return b.ObserveWindows(cookieDecodedPosition)
}

// DerivedForms selects only facts for the complete, committed derived
// view. A negative result has FormComplete, an absent one has no flags.
func DerivedForms(l ragel.LiteralProjection, width int) (uint16, uint16) {
	bits, known := l.Classes(fieldDecodedClasses)
	if !known || width <= 0 {
		return 0, 0
	}
	flags, lead := uint16(FormComplete), uint16(HeadKnown)
	for _, v := range [...]struct {
		mask       uint64
		form, head uint16
	}{
		{decPadded, FormPadded, 0}, {decSensor, FormSensor, 0}, {decExcluded, FormExcludedHead, 0},
		{decMagic | decSerial, FormTransferPrefix, 0}, {decSerial, 0, Serialization},
		{decEscape, 0, EscapeHead}, {decHex, 0, HexOctet}, {decQuartet, 0, Quartet},
	} {
		if bits&v.mask != 0 {
			flags |= v.form
			lead |= v.head
		}
	}
	if width >= cookieDecodedPosition.MinBytes {
		pos, ok := l.Windows(cookieDecodedPosition)
		if !ok {
			return 0, 0
		}
		if pos != 0 {
			flags |= FormExcludedPosition
		}
	}
	return flags, lead
}

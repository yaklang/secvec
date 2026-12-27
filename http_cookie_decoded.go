//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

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
)

var cookieDecodedClasses = func() *ragel.TrackClassifier {
	core, err := compileWireForms(cookiePaddingPattern, cookieSensorPattern, cookieExcludedPattern,
		cookieSerialPattern, cookieOtherPattern, cookieEscapePattern).WithOutputs(
		decPadded, decSensor, decExcluded, decSerial, decMagic, decEscape)
	if err != nil {
		panic(err)
	}
	start, err := scalarTransfers.CompilePrefix(ragel.TransferPrefix{Hex: decHex, Base64: decQuartet}, 512)
	if err != nil {
		panic(err)
	}
	both, err := ragel.JoinASCIIClassifiers(core, start, 1024)
	if err != nil {
		panic(err)
	}
	p, err := ragel.CompileTrackClassifier(both, ragel.TrackMaskDecoded, decExcluded|decSerial|decMagic|decEscape|decHex|decQuartet)
	if err != nil {
		panic(err)
	}
	return p
}()

var cookieDecodedPosition = func() ragel.TrackWindow {
	p, err := ragel.CompileFieldWindows(ragel.FieldWindow{Start: 257, Width: 1, Classifier: cookiePositionForm})
	if err != nil {
		panic(err)
	}
	return ragel.TrackWindow{Windows: p, Tracks: ragel.TrackMaskDecoded, MinBytes: 263}
}()

// Only normalized token and leading-byte facts are returned here.
// The two spellings must never be ORed into one set of flags.
func cookieDecodedFacts(f ragel.LiteralProjection, n int) (flags uint16, head cookieLeadFacts) {
	bits, ok := f.Classes(cookieDecodedClasses)
	if !ok || n == 0 {
		return 0, 0
	}
	flags = formChecked
	head = cookieHeadKnown
	if bits&decPadded != 0 {
		flags |= formPadded
	}
	if bits&decSensor != 0 {
		flags |= formSensor
	}
	if bits&decExcluded != 0 {
		flags |= formExcludedHead
	}
	if bits&decSerial != 0 {
		head |= cookieSerialization
	}
	if bits&(decSerial|decMagic) != 0 {
		flags |= formTransferPrefix
	}
	if bits&decEscape != 0 {
		head |= cookieEscapeHead
	}
	if bits&decHex != 0 {
		head |= cookieHexOctet
	}
	if bits&decQuartet != 0 {
		head |= cookieQuartet
	}
	if n >= 263 {
		position, ok := f.Windows(cookieDecodedPosition)
		if !ok {
			return 0, 0
		}
		if position != 0 {
			flags |= formExcludedPosition
		}
	}
	return
}

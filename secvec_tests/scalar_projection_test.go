package secvec_tests

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/projector"
)

type scalarKind = fielddecision.ScalarKind

const (
	cleanHex          = fielddecision.ScalarHex
	cleanIdent        = fielddecision.ScalarIdentifier
	cleanNumber       = fielddecision.ScalarNumber
	cleanDotTilde     = fielddecision.ScalarDotted
	cleanTimestamp    = fielddecision.ScalarTime
	maxPendingDecimal = fielddecision.DecimalLimit
	maxPendingScalar  = 64
)

func terminalValues(raw []byte) (ragel.TerminalFacts, scalarKind, bool) {
	f, ok := fieldplan.Standalone().ProjectTerminal(ragel.FlowContent, raw)
	if !ok || !f.Rollup.Complete || f.StatisticsOnly {
		return f, 0, false
	}
	k, admit := projector.Classify(ragel.ViewFacts{Bytes: f.Rollup.Width}, f.Forms, f.Word)
	return f, k, admit
}

func hexTerminal(raw []byte) bool {
	_, k, ok := terminalValues(raw)
	return ok && k == cleanHex
}

func unsignedProjection(raw []byte, v *secvec.PVec2x, p *secvec.ProjectionKeys) bool {
	f, k, ok := terminalValues(raw)
	if !ok || k != cleanNumber || f.Forms&fieldplan.ScalarUnsigned == 0 {
		return false
	}
	return scalarProjection(f, k, v, p)
}

func scalarProjection(f ragel.TerminalFacts, kind scalarKind, v *secvec.PVec2x, p *secvec.ProjectionKeys) bool {
	out, ok := projector.Scalar(f.Rollup, kind, f.Forms&fieldplan.ScalarBoolean != 0, p != nil)
	if !ok {
		return false
	}
	*v = out
	if p != nil {
		*p = secvec.ProjectionKeys{}
		if f.Rollup.Width > 1 {
			p.Width, p.Channels, p.Sketch = f.Rollup.Width, f.Rollup.Channels, f.Rollup.Sketch
		}
	}
	return true
}

var nibbleGrammar = fieldplan.CompileWireForms("[0-9a-fA-F]")

func nibbleDigit(c byte) bool { return nibbleGrammar.Classify([]byte{c}) != 0 }
func decodedNibble(c byte) (byte, bool) {
	n := ragel.ASCIIHexValue(c)
	if n < 0 {
		return 0, false
	}
	return byte(n), true
}

func TestIndependentTerminalBounds(t *testing.T) {
	if _, _, ok := terminalValues(nil); ok {
		t.Fatal("empty terminal admitted")
	}
	var keys secvec.ProjectionKeys
	var v secvec.PVec2x
	if unsignedProjection([]byte("+1"), &v, &keys) || keys.Width != 0 || keys.View.Width() != 0 || keys.Channels != 0 || keys.Normalized || keys.Merge || keys.Sketch != ([secvec.SketchDimCount]int16{}) || v != (secvec.PVec2x{}) {
		t.Fatal("signed value was admitted as unsigned")
	}
}

// The reference decisions deliberately do not call the streaming scalar
// classifier. They verify its boundary, sign and whole-word semantics.
func fixtureInteger(b []byte) bool {
	if len(b) == 0 || len(b) > maxPendingDecimal {
		return false
	}
	if b[0] == '-' || b[0] == '+' {
		b = b[1:]
	}
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
func fixtureDigest(b []byte) bool {
	n := len(b)
	if n != 32 && n != 36 && n != 40 && n != 64 {
		return false
	}
	hasDigit := false
	for i, c := range b {
		if n == 36 && (i == 8 || i == 13 || i == 18 || i == 23) {
			if c != '-' {
				return false
			}
			continue
		}
		if c >= '0' && c <= '9' {
			hasDigit = true
			continue
		}
		if !(c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return n == 36 || hasDigit
}
func fixtureIdentifier(b []byte) bool {
	if len(b) == 0 || len(b) > 23 || b[0] == '-' || len(b) >= 8 && b[0] == 'P' && (b[1] == 'D' || b[1] == 'H') {
		return false
	}
	tags, hits, word := fieldplan.Identifiers().MatchWord(b)
	return word && hits == 0 && tags&fieldplan.HasLetter != 0
}

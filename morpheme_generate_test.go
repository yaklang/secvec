//go:build secvec_morpheme_gen

package secvec

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"go/format"
	"math"
	"os"
	"testing"

	"github.com/yaklang/secvec/morpheme"
)

// The generator has no corpus path, labels file, holdout or network input.
// Use only the built-in training partition. Contrast examples retain the
// parent group and are produced only after the split.
func authorizedContrasts() ([]AuthorizedMorphemeSample, int) {
	train, _ := BuildAuthorizedMorphemeTrainingSamples()
	n := len(train)
	w := morpheme.NewWorkspace()
	var prose, words, nums [][]byte
	for _, s := range train {
		if s.IsAttack {
			continue
		}
		w.Scan(s.Payload, morpheme.DefaultConfig())
		switch s.Label {
		case ClassBenignNaturalText:
			if len(w.EffectiveIslands()) == 0 {
				prose = append(prose, s.Payload)
			}
		case ClassBenignAlphaIdent:
			if scalarNotation(w) == notationName {
				words = append(words, s.Payload)
			}
		case ClassBenignNumeric:
			a := w.PrimaryAtoms()
			if len(a) == 1 && a[0].Kind == morpheme.AtomInteger {
				nums = append(nums, s.Payload)
			}
		}
	}
	for i, s := range train[:n] {
		switch s.Label {
		case ClassSQLi, ClassXSS, ClassCMDi, ClassSSTI, ClassPathTraversal, ClassSSRF, ClassNoSQLiLDAPi, ClassCodeWebShell, ClassXXE, ClassJNDI:
		default:
			if s.IsAttack {
				s.Label = "other"
			} else {
				s.Label = "benign"
			}
		}
		if !s.IsAttack {
			train[i] = s
			continue
		}
		w.Scan(s.Payload, morpheme.DefaultConfig())
		if s.Label == ClassSQLi {
			train = appendClauseContrasts(train, s, w.PrimaryAtoms(), nums)
		}
		for _, g := range w.EffectiveIslands() {
			if !boundNumeric(&g) {
				continue
			}
			// Reduce context to the smallest typed RHS. The resulting arithmetic
			// example contains neither the delimiter nor the boolean introducer.
			b := g.Binding
			if s.Label == ClassSQLi && b.LeftNumeric && b.Edge == morpheme.AtomQuote {
				train = appendGapContrasts(train, s, b)
			}
			s.Label = ClassSQLi
			train = append(train, AuthorizedMorphemeSample{Payload: s.Payload[b.OperandStart:b.OperandEnd], Label: "benign", GroupKey: s.GroupKey, IsHardNegative: true})
			// Preserve the same observed expression in variable amounts of prose.
			for k := 0; k < 4 && len(prose) > 0; k++ {
				p := bytes.Repeat(append(bytes.Clone(prose[(i+k)%len(prose)]), ' '), 1<<(2*k))
				v := bytes.Join([][]byte{p, s.Payload, p}, []byte(" "))
				pos := s
				pos.Payload = v
				train = append(train, pos)
				train = append(train, AuthorizedMorphemeSample{Payload: bytes.Join([][]byte{p, s.Payload[b.OperandStart:b.OperandEnd], p}, []byte(" ")), Label: "benign", GroupKey: s.GroupKey, IsHardNegative: true})
			}
			break
		}
		train[i] = s
	}
	// Identifier + numeric series are ordinary scalar contrasts. No business
	// vocabulary or literal identifier is used at inference.
	for i, p := range words {
		if len(nums) == 0 {
			break
		}
		a, b, c := nums[i%len(nums)], nums[(i+1)%len(nums)], nums[(i+2)%len(nums)]
		x := bytes.Join([][]byte{a, b, c}, []byte("-"))
		train = append(train, AuthorizedMorphemeSample{Payload: bytes.Join([][]byte{p, x}, []byte(" ")), Label: "benign", IsHardNegative: true})
	}
	return train, n
}

// Use only operators and operands already paired in a positive
// training example. Match the separator distribution on both sides
// of the class boundary. Never add an isolated word as a positive.
func appendGapContrasts(train []AuthorizedMorphemeSample, s AuthorizedMorphemeSample, b morpheme.Binding) []AuthorizedMorphemeSample {
	prefix, op, rhs := s.Payload[:b.EdgeStart], s.Payload[b.OperatorStart:b.OperatorEnd], s.Payload[b.OperandStart:b.OperandEnd]
	if len(prefix) == 0 || len(op) == 0 || len(rhs) == 0 {
		return train
	}
	for _, gap := range []string{"\u0085", "\\u0085", "%C2%85", "\u2003", "\u200b", "/**/"} {
		sp := []byte(gap)
		pos := s
		pos.Payload = bytes.Join([][]byte{prefix, op, rhs}, sp)
		neg := AuthorizedMorphemeSample{Payload: bytes.Join([][]byte{prefix, rhs}, sp), Label: "benign", GroupKey: s.GroupKey, IsHardNegative: true}
		train = append(train, pos, neg)
	}
	return train
}

func appendClauseContrasts(train []AuthorizedMorphemeSample, s AuthorizedMorphemeSample, a []morpheme.Atom, nums [][]byte) []AuthorizedMorphemeSample {
	if len(nums) == 0 {
		return train
	}
	for i := 0; i+2 < len(a); i++ {
		if a[i].Roles&morpheme.RoleSetConnector == 0 || a[i+1].Roles&morpheme.RoleProjection == 0 {
			continue
		}
		n := nums[len(train)%len(nums)]
		prefix := bytes.Join([][]byte{n, s.Payload[a[i].RawStart:a[i].RawEnd]}, nil)
		train = append(train, AuthorizedMorphemeSample{Payload: prefix, Label: "benign", GroupKey: s.GroupKey, IsHardNegative: true})
		pos := s
		pos.Payload = bytes.Join([][]byte{n, s.Payload[a[i].RawStart:]}, nil)
		train = append(train, pos)
		break
	}
	return train
}

func TestGenerateMorphemeModel(t *testing.T) {
	samples, n := authorizedContrasts()
	h := sha256.New()
	for _, s := range samples {
		fmt.Fprintf(h, "%q %t %t %q %q\n", s.Label, s.IsAttack, s.IsHardNegative, s.GroupKey, s.Payload)
	}
	m, err := trainMorpheme(samples, RepSemanticCore, "built-in train partition plus within-partition contrasts", true)
	if err != nil {
		t.Fatal(err)
	}
	q := func(x float64) int16 {
		v := math.Round(x * islandScale)
		if math.IsNaN(v) || v < math.MinInt16 || v > math.MaxInt16 {
			t.Fatalf("invalid coefficient %g", x)
		}
		return int16(v)
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "// Code generated by go generate morpheme_projection.go; DO NOT EDIT.\n// Built-in training split: %d originals, %d contrasts. SHA-256 %x\npackage secvec\n\n", n, len(samples)-n, h.Sum(nil))
	fmt.Fprintln(&b, "var jointIslandWeights = [...]islandWeightRow{")
	for i, label := range m.Classes {
		fmt.Fprintf(&b, "{Label:%q,Bias:%d,Coef:[islandDims]int16{\n", label, q(m.B[i]))
		for j := 0; j < m.Dim; j++ {
			fmt.Fprintf(&b, "%d,", q(m.W[i*m.Dim+j]))
			if j%13 == 12 {
				fmt.Fprintln(&b)
			}
		}
		fmt.Fprintln(&b, "}},")
	}
	fmt.Fprintln(&b, "}")
	src, err := format.Source(b.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile("morpheme_joint_weights.go", src, 0644); err != nil {
		t.Fatal(err)
	}
	t.Logf("built-in original %d derived %d classes %d digest %x", n, len(samples)-n, len(m.Classes), h.Sum(nil))
}

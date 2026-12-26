package secvec

import (
	"encoding/base64"

	"github.com/yaklang/minirehs/ragel"
)

var (
	strictRawStdB64 = base64.RawStdEncoding.Strict()
	strictRawURLB64 = base64.RawURLEncoding.Strict()
)

// One transport declaration is shared by the admission hint, complete
// projection and scalar classifiers. The alphabet excludes high bytes,
// C0 other than horizontal tab, and DEL. Only the policy owns the set of
// leading octets that can introduce an operation.
var scalarTransfers = func() *ragel.TransferPlan {
	const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	p, err := ragel.CompileTransferPlan(ragel.TransferSpec{
		KeyFirst: letters, KeyRest: letters + "_0123456789",
		MaxName: 24, MinAssigned: 7, MaxPercent: 258, MaxBase64: 344,
		HexLead: ";&|$\x60",
		Reject:  [4]uint64{0xffffffff &^ (1 << '\t'), 1 << 63, ^uint64(0), ^uint64(0)},
	})
	if err != nil {
		panic(err)
	}
	return p
}()

// Each layer must shrink the spelling. No decoded view is pooled with
// another field, used as a negative signal, or retained for reporting.
func encodedScalar(raw []byte) scalarProof {
	return encodedScalarMasked(raw, nil)
}

func encodedScalarMasked(raw []byte, m *[4]uint64) scalarProof {
	return encodedProjection(raw, m, nil)
}

func encodedProjection(raw []byte, m *[4]uint64, views *fieldProjections) scalarProof {
	if len(raw) < 8 || len(raw) > 384 {
		return scalarProof{}
	}
	if encodedCommand(raw) {
		return scalarProof{ClassCMDi, "encoded_command"}
	}
	if len(raw) > 344 {
		return scalarProof{}
	}
	t := scalarTransfers.Field(raw, m)
	if t.Kind() == ragel.NoTransfer {
		return scalarProof{}
	}
	if start, _ := t.Span(); start != 0 {
		views = nil
	}
	return scalarLayers(t, views)
}

func scalarLayers(t ragel.TransferToken, views *fieldProjections) scalarProof {
	var buf [2][258]byte
	b := t.Bytes()
	var mask [4]uint64
	sawBase64 := false
	for depth := 0; depth < 3 && len(b) >= 4; depth++ {
		dst := buf[depth&1][:]
		next, dm, is64, markup := scalarLayer(b, dst, &mask, depth, sawBase64, t, views)
		if len(next) < 3 || len(next) > maxNumericView || len(next) >= len(b) || !scalarTransfers.Allows(&dm) {
			break
		}
		b, mask = next, dm
		sawBase64 = sawBase64 || is64
		if markup {
			if p := decodedScalarOperationMasked(b, &mask); p.family == ClassXSS {
				return p
			}
			break
		}
		if sawBase64 {
			if p := decodedScalarOperationMasked(trimScalar(b), &mask); p.family != "" {
				return p
			}
		}
	}
	return scalarProof{}
}

// Only the complete outer spelling can borrow an existing URI projection.
// After the first layer, percent and hex eligibility use the exact output
// alphabet recorded by the preceding decoder.
func scalarLayer(b, dst []byte, prior *[4]uint64, depth int, saw64 bool, t ragel.TransferToken, views *fieldProjections) (out []byte, mask [4]uint64, is64, markup bool) {
	if saw64 && b[0] == '\\' {
		var ok bool
		out, _, ok = requestHexPlan.Decode(dst[:0], b, &mask)
		if ok && len(out) >= 8 && len(out) < len(dst) && !maskHas(&mask, '\\') && out[0] == '<' && out[len(out)-1] == '>' {
			return out, mask, false, true
		}
		out = nil
		return
	}
	if depth == 0 && t.Kind() == ragel.PercentTransfer || depth > 0 && maskHas(prior, '%') {
		if len(b) > len(dst) || depth > 0 && !saw64 && maskHas(prior, '+') {
			return
		}
		var ok bool
		if depth == 0 && views != nil {
			out, mask, ok = views.layer(b, nil, false, uriTextPlan)
		} else {
			out, ok = uriTextPlan.Decode(dst[:0], b, &mask)
		}
		if !ok {
			out = nil
		}
		return
	}
	if saw64 && len(b) >= 6 && len(b)&1 == 0 && isByteMaskSubset(*prior, scalarHexAlphabet) {
		// Decimal-only spellings are eligible solely as an intermediate
		// layer when the following token is itself hexadecimal.
		var r ragel.RadixReader
		r.Reset(ragel.HexTransfer)
		n, f := r.Feed(b, dst, true)
		if f.Status == 0 && (f.HexLetter || depth < 2 && len(b)%4 == 0 && f.HexOnly) {
			return dst[:n], f.Mask, false, false
		}
	}
	if depth != 0 {
		t = scalarTransfers.Base64(b)
	}
	if t.Kind() == ragel.Base64Transfer {
		f := t.Decode(dst)
		if f.Status == 0 {
			return dst[:f.Written], f.Mask, true, false
		}
	}
	return
}

var scalarHexAlphabet = ragel.BuildByteSetMask("0123456789abcdefABCDEF")

func printableBase64Token(b, dst []byte) int {
	f := scalarTransfers.Base64(b).Decode(dst)
	if f.Status != 0 {
		return 0
	}
	return f.Written
}

func decodedScalarOperation(b []byte) scalarProof {
	return decodedScalarOperationMasked(b, nil)
}

func decodedScalarOperationMasked(b []byte, m *[4]uint64) scalarProof {
	if len(b) < 3 {
		return scalarProof{}
	}
	if interruptedOperationMasked(b, m) || completeLaunchBytes(b) {
		return scalarProof{ClassCMDi, "encoded_command"}
	}
	if (m == nil || m[0]&(1<<':'|1<<'/') != 0 || m[1]&(1<<('\\'&63)) != 0) && internalEndpoint(b, fetchDestination) {
		return scalarProof{ClassSSRF, "encoded_endpoint"}
	}
	if b[0] == '<' && (browserScalar(b) != "" || inlineBrowserAction(b)) {
		return scalarProof{ClassXSS, "encoded_markup"}
	}
	if role := templateOperation(b); role != "" {
		return scalarProof{ClassSSTI, role}
	}
	if (m == nil || (m[0]&(1<<':'|1<<'"') == (1<<':'|1<<'"') && (maskLetter(m, 'o') || maskLetter(m, 'c')))) &&
		matchPHPSerializedObject(b) {
		return scalarProof{ClassDeserialization, "encoded_php_object"}
	}
	if m != nil {
		if ser, _, _ := matchHexOrLatin1JavaStreamState(b, *m, true); ser != 0 {
			return scalarProof{ClassDeserialization, "encoded_hex_java_stream"}
		}
	} else if ser, _, _ := matchHexOrLatin1JavaStreamState(b, [4]uint64{}, false); ser != 0 {
		return scalarProof{ClassDeserialization, "encoded_hex_java_stream"}
	}
	if ser, _, _ := peelCleanBase64DeserWithFixedState(b, false, allFixedPrefixBits); ser != 0 {
		return scalarProof{ClassDeserialization, "double_base64_serialized_stream"}
	}
	if transportedSQL(b, false) {
		return scalarProof{ClassSQLi, "encoded_statement"}
	}
	return scalarProof{}
}

// Fold ASCII byte escapes into the caller-owned destination. A full
// buffer must be treated as a potentially truncated result.
func foldUnicodeHexEscapes(src, dst []byte) int {
	view, _, _ := requestHexPlan.Decode(dst[:0:len(dst)], src, nil)
	return len(view)
}

package secvec

import (
	"crypto/sha256"
	"fmt"
	"testing"
)

func TestCleanSegmentResetsReusedEncodingCounters(t *testing.T) {
	eng := getRulesEngine()
	ws := eng.acquireWorkspace()
	defer eng.releaseWorkspace(ws)
	clean := []byte("delivery window for store orders")
	span := SegmentSpan{End: len(clean)}
	for _, reuse := range []bool{false, true} {
		ws.cv.evasionUnicodeHits = 3
		ws.cv.normLen = 9
		var summary segmentSummary
		vec := fullProjection.evaluateSegmentVector(eng, ws, clean, clean, span, 0, SensitivityBalanced, false, 0, false, reuse, &summary)
		if vec[DimEvasionUnicodeSplit] != 0 || ws.cv.evasionUnicodeHits != 0 || ws.cv.normLen != 0 {
			t.Fatalf("clean input inherited encoding counters, reuse=%t", reuse)
		}
	}
}

func TestIdentifierPairGate(t *testing.T) {
	var gc gatePatternCollector
	// One rejected successor per pair. Include digits and both punctuation
	// codes, and exercise mixed case at registration and lookup.
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789_-"
	for i := range alphabet {
		for j := range alphabet {
			word := []byte{alphabet[i], alphabet[j], alphabet[(i+7*j)%len(alphabet)]}
			if word[1] >= 'a' && word[1] <= 'z' {
				word[1] -= 'a' - 'A'
			}
			gc.markIdent3Gram(string(word))
		}
	}
	eng := &payloadRulesEngine{identRejectPairs: gc.identRejectPairs, identifierWords: compileIdentifierPlan(&gc.identRejectPairs)}
	for i := range alphabet {
		for j := range alphabet {
			for k := range alphabet {
				raw := [3]byte{alphabet[i], alphabet[j], alphabet[k]}
				if i < 26 {
					raw[0] -= 'a' - 'A'
				}
				rejected := k == (i+7*j)%len(alphabet)
				want := raw[0] != '-' && (i < 26 || j < 26 || k < 26) && !rejected
				if isStrictCleanAlphaIdent(raw[:], eng) != want {
					t.Fatalf("unexpected gate for %q", raw[:])
				}
			}
		}
	}
	for _, in := range []string{"", "5", "_1", "-x", "x.", "?x", "b8\x00", "a\xffc", "PD000000", "PH000000", "bbbbbbbbbbbbbbbbbbbbbbbb"} {
		if isStrictCleanAlphaIdent([]byte(in), eng) {
			t.Errorf("admitted %q", in)
		}
	}
	for _, in := range []string{"x", "6A", "Z_", "_a", "pD"} {
		if !isStrictCleanAlphaIdent([]byte(in), eng) {
			t.Errorf("rejected %q", in)
		}
	}
}

func TestFastCleanAlphaIdentBitIdentity(t *testing.T) {
	eng := getRulesEngine()
	ws := eng.acquireWorkspace()
	defer eng.releaseWorkspace(ws)

	samples := []string{
		"a", "id", "ok", "v1", "en-US", "zh_CN", "paid", "laptop", "status", "keyword",
		"created_at", "active_orders", "true", "false", "TRUE", "FALSE", "Bearer", "GET", "POST",
		"deadbeef01234567", "TokenAbCdEf123456789", "order_item_2026_v2", "user-profile-header",
		"whoami", "sqlmap", "select0", "select-1", "googlebot", "ro0ab1234", "__proto__", "codemirror",
		"webpackchunk", "_0x1234", "PD94bWw8c2NyaXB0", "eyJhbGciOiJIUzI1NiJ9", "-nop",
	}
	for i := 0; i < 512; i++ {
		sum := sha256.Sum256([]byte(fmt.Sprintf("ident-seed-%d", i)))
		const alpha = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"
		ln := 1 + (int(sum[0]) % 23)
		buf := make([]byte, ln)
		for j := 0; j < ln; j++ {
			buf[j] = alpha[int(sum[j+1])%len(alpha)]
		}
		samples = append(samples, string(buf))
	}

	for _, s := range samples {
		raw := []byte(s)
		got := EmbedPayload2x(raw)
		var summary segmentSummary
		want := fullProjection.evaluateSegmentVector(eng, ws, raw, raw, SegmentSpan{End: len(raw)}, 0, SensitivityBalanced, false, 0, true, false, &summary)
		if got != want {
			for d := 0; d < DimPVec2x; d++ {
				if got[d] != want[d] {
					t.Fatalf("ident %q (fast=%t) mismatch at dim %d: got=%g want=%g", s, isStrictCleanAlphaIdent(raw, eng), d, got[d], want[d])
				}
			}
		}
	}
}

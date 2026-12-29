package secvec

import (
	"crypto/sha256"
	"fmt"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// Force the full coordinate calculation directly from committed interval
// facts, independently of the public fast terminal chosen for an identifier.
func testIntervalVector(t *testing.T, session *FieldSession, seed *segmentSeed, raw []byte, reuse bool) (v PVec2x) {
	t.Helper()
	a, err := standaloneActions()
	if err != nil {
		t.Fatal(err)
	}
	if err = session.Reset(plans.FlowPayload, 0, func(FieldResult) {}); err != nil {
		t.Fatal(err)
	}
	calls := 0
	err = session.ObserveActions(func(field FieldActionFacts) {
		calls++
		view := field.Actions
		st := view.Statistics()
		d := segmentPolicy{sp: SegmentSpan{End: len(raw)}, whole: len(raw), profile: SensitivityBalanced, reuse: reuse, focus: true}
		var sum segmentSummary
		if !reuse {
			sum, _ = a.inputs(&st, view.Results()).summarize(d.sp, 0, false, view.Coordinates())
		}
		if window, ok := a.prepareInterval(seed, view, d, sum); !ok || window.Anchor || window.Prefix {
			t.Fatalf("unexpected interval demand %+v, ok=%v", window, ok)
		}
		row, need := a.finishInterval(seed, view, ragel.LocalWindow{})
		if need != 0 {
			t.Fatalf("missing interval facts %v", need)
		}
		v = row
	})
	if err != nil {
		t.Fatal(err)
	}
	if n, err := session.Feed(raw, true); err != nil || n != len(raw) || calls != 1 {
		t.Fatalf("committed %d/%d, actions=%d, err=%v", n, len(raw), calls, err)
	}
	return
}

func TestCleanSegmentResetsReusedEncodingCounters(t *testing.T) {
	var session FieldSession
	var seed segmentSeed
	clean := []byte("delivery window for store orders")
	for _, reuse := range []bool{false, true} {
		seed.cv.evasionUnicodeHits = 3
		seed.cv.normLen = 9
		vec := testIntervalVector(t, &session, &seed, clean, reuse)
		if vec[DimEvasionUnicodeSplit] != 0 || seed.cv.evasionUnicodeHits != 0 || seed.cv.normLen != 0 {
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
	var session FieldSession
	var seed segmentSeed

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
		want := testIntervalVector(t, &session, &seed, raw, false)
		if got != want {
			for d := 0; d < DimPVec2x; d++ {
				if got[d] != want[d] {
					t.Fatalf("ident %q (fast=%t) mismatch at dim %d: got=%g want=%g", s, isStrictCleanAlphaIdent(raw, eng), d, got[d], want[d])
				}
			}
		}
	}
}

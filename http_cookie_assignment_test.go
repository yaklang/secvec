//go:build minirehs_regions

package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestCookieAssignmentFacts(t *testing.T) {
	pairs := argumentContractPairs(t)
	for _, tc := range []struct {
		data             string
		simple, distinct bool
	}{
		{"a=one&b=two", true, true},
		{"a=one&A=two", false, false},
		{"a.b=one&c=two", false, true},
		{"a=b=c", false, false},
		{"_method=post&n=1", false, false},
		{"key=value&", true, true},
		{"key=value&&a=1", false, false},
		{"name=one&name=two", false, false},
		{"a=one&b=two words", false, true},
		{"a=1&" + strings.Repeat("x", 49) + "=2", true, false},
	} {
		b := []byte(tc.data)
		shape := captureCookieAssignments(b)
		// Independently compiled telemetry must report the same key certificate.
		if telemetry := pairs(b); telemetry.Distinct != shape.Distinct {
			t.Errorf("%q telemetry distinct %t, assignment %t", b, telemetry.Distinct, shape.Distinct)
		}
		// Simple is the admission contract. A structurally delimited pair
		// with a repeated or forbidden key cannot discharge that contract.
		if shape.Simple != tc.simple {
			t.Errorf("%q simple %t, want %t", b, shape.Simple, tc.simple)
		}
		if shape.Distinct != tc.distinct {
			t.Errorf("%q distinct %t, want %t", b, shape.Distinct, tc.distinct)
		}
	}
}

func TestCookieAssignmentProjectionIsolation(t *testing.T) {
	raw := []byte("a=one&a=two")
	decoded := []byte("a=one&b=two")
	read := captureCookieAssignments
	a, b := read(raw), read(decoded)
	if a.Simple || !b.Simple {
		t.Error("projection leaked or duplicate key certified simple")
	}
	if read(raw).Distinct || !read(decoded).Distinct {
		t.Error("temporary views aliased")
	}
	if n := testing.AllocsPerRun(100, func() {
		if read(raw) != a {
			t.Fatal("changed after reuse")
		}
	}); n != 0 {
		t.Fatal(n)
	}
}

func TestCookieNameTokenTrackScope(t *testing.T) {
	const name = uint64(1) << (factExcerptBase + upExcerptName)
	for _, pure := range []bool{false, true} {
		reader, err := NewPayloadActionCheck(pure)
		if err != nil {
			t.Fatal(err)
		}
		defer reader.Close()
		check := func(input []byte, want bool, compareDecoded bool) {
			t.Helper()
			seen := 0
			if err := reader.Scan(input, func(a ragel.FlowActions) {
				seen++
				raw, ok := a.Literals(ragel.TrackRaw).Bits()
				st := a.Statistics()
				if a.Status() != 0 || st.BytesTotal != len(input) || !ok || (raw&name != 0) != want {
					t.Fatalf("wrong raw evidence for width %d, known=%t hit=%t", len(input), ok, raw&name != 0)
				}
				if compareDecoded {
					norm, ok := a.Literals(ragel.TrackDecoded).Bits()
					if !ok || !st.HasDecoded || st.NormLen != len("label=filename-7") || norm&name == 0 || raw&name != 0 {
						t.Fatal("crossed the spelling boundary")
					}
				}
			}); err != nil || seen != 1 {
				t.Fatal(err, seen)
			}
		}
		check([]byte("label=file%6Eame-7"), false, true)
		// Private spellings and a prefix have no right to borrow the
		// complete parent track. Each is a new independent occurrence.
		check([]byte("label=FiLeNaMe-007"), true, false)
		check([]byte("label=blue-gray7"), false, false)
		check([]byte("label=filename-7")[:5], false, false)
	}
}

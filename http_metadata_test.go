package secvec

import (
	"regexp"
	"strings"
	"testing"
)

func TestHTTPMetadataMatchers(t *testing.T) {
	const clock = "1728351411000"
	const counterTail = "|" + clock + "|1|2|a-b.example.org/path"
	const tokenHead = "id:123-ABC-456&token:_mch-"
	const tokenTail = "-" + clock + "-42"
	const metricPairs = "|MCA|1|MCB|2|MCC|3"
	const sessionPairs = "$a:1$_:2$z9:a_.-"
	hex16 := strings.Repeat("aF09", 4)
	hex64 := strings.Repeat(hex16, 4)
	trace := "$123456_" + strings.Repeat("A", 24) + "-0a0"
	for _, tc := range []struct {
		name    string
		match   func(string) bool
		pattern string
		valid   []string
		invalid []string
	}{
		{
			"etag", matchHTTPHexETag, `^(?:W/)?"[[:xdigit:]]{8,64}(?:-[[:xdigit:]]{1,16})?"$`,
			[]string{`"01234aBc"`, `W/"` + hex64 + "-" + hex16 + `"`, `"01234567-f"`},
			[]string{`w/"01234567"`, `"1234567"`, `"` + hex64 + `0"`, `"01234567-"`, `"01234567-` + hex16 + `f"`},
		},
		{
			"trace", matchTraceID, `^-?[0-9]{1,3}(?:\$[0-9]{6,12}_[A-Za-z0-9]{6,12})*\$[0-9]{6,12}_[A-Za-z0-9_-]{24,64}-[0-9]+[a-z][0-9]+$`,
			[]string{
				"1" + trace, "-123$123456_abc123$123456789012_abcdefABC123" + trace,
				"12$123456789012_" + strings.Repeat("a-_0", 16) + "-123z456",
				"0$123456_" + strings.Repeat("-", 24) + "-0e0",
			},
			[]string{
				"1234" + trace, "1$12345_abc123" + trace, "1$123456_abc-12" + trace,
				"1$123456_abcde" + trace, "1$123456_abcdefghijklm" + trace,
				"1$123456_" + strings.Repeat("x", 23) + "-0a0",
				"1$123456_" + strings.Repeat("x", 65) + "-0a0", "1" + trace + "-1A2",
			},
		},
		{
			"counters", matchVisitCounters, `^(?:[[:xdigit:]]{16,64}\|)?[A-Za-z0-9]{3,12}\|[0-9]{13}\|[0-9]{1,6}\|[0-9]{1,2}\|(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}(?:/[A-Za-z0-9_-]+)+$`,
			[]string{
				"aZ0" + counterTail, hex16 + "|abc" + counterTail + "/_-/0",
				hex64 + "|123456789012|" + clock + "|123456|12|-.ab/c",
			},
			[]string{
				hex16[:15] + "|abc" + counterTail, hex64 + "0|abc" + counterTail,
				"12" + counterTail, "1234567890123" + counterTail, "abc" + counterTail + "/",
				"abc|" + clock + "|1234567|1|a.org/x", "abc|" + clock + "|1|123|a.org/x",
				"abc|" + clock + "|1|2|a..org/x", "abc|" + clock + "|1|2|a.b/x", "abc|" + clock + "|1|2|ab/x",
			},
		},
		{
			"times", matchVisitTimes, `^[0-9]{13}\|[0-9]+\|[0-9]{13}\|\|$`,
			[]string{clock + "|0|" + clock + "||", clock + "|" + strings.Repeat("1", 70) + "|" + clock + "||"},
			[]string{clock + "||" + clock + "||", clock + "|0|" + clock + "|", "0" + clock + "|1|" + clock + "||"},
		},
		{
			"token", matchVisitorToken, `^id:[0-9]{3}-[A-Z]{3}-[0-9]{3}&token:_mch-(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}-[0-9]{13}-[0-9]+$`,
			[]string{tokenHead + "a.ab" + tokenTail, tokenHead + "a-1.--.c-D.co.uk-" + clock + "-0"},
			[]string{
				tokenHead + "com" + tokenTail, tokenHead + "a.c0" + tokenTail, tokenHead + "a.xy-" + tokenTail,
				tokenHead + "a.org-" + clock[1:] + "-2", tokenHead + "a.org-" + clock + "--2", tokenHead + "a.org-" + clock + "-",
			},
		},
		{
			"visitor metrics", matchVisitorMetrics, `^-?[0-9]{8,10}(?:\|(?:MC[A-Z]+|vVersion)(?:-[0-9]{10}s?)?\|[A-Za-z0-9_.-]+){4,}$`,
			[]string{
				"12345678" + metricPairs + "|vVersion|1.2.3",
				"-1234567890" + metricPairs + "|MCXYZ-1234567890s|.-_|vVersion-0000000000|a",
			},
			[]string{
				"12345678" + metricPairs, "1234567" + metricPairs + "|MCD|4",
				"12345678901" + metricPairs + "|MCD|4", "12345678" + metricPairs + "|MC|4",
				"12345678" + metricPairs + "|MCD-|4", "12345678" + metricPairs + "|MCD-123456789s|4",
			},
		},
		{
			"session metrics", matchSessionMetrics, `^[A-Za-z_][A-Za-z_0-9]*:[[:xdigit:]]{16,64}(?:\$[A-Za-z_][A-Za-z_0-9]*:[A-Za-z0-9_.-]+(?:;exp-(?:session|[0-9]{13}))?){3,}$`,
			[]string{
				"_:" + hex16 + sessionPairs,
				"a_9:" + hex64 + "$_7:0;exp-session" + sessionPairs + ";exp-" + clock,
			},
			[]string{
				"0:" + hex16 + sessionPairs, "a:" + hex16[:15] + sessionPairs, "a:" + hex64 + "0" + sessionPairs,
				"a:" + hex16 + "$a:1$b:2", "a:" + hex16 + sessionPairs + ";exp-" + clock[1:],
				"a:" + hex16 + sessionPairs + ";exp-session;exp-session",
			},
		},
		{
			"clock", matchMetricClock, `^[0-9]+\$[0-9]{10}:[0-9]+\.[0-9]+::$`,
			[]string{"1$1234567890:0.0::", "123$0000000000:42.123456789::"},
			[]string{"1$123456789:0.0::", "1$12345678901:0.0::", "1$1234567890:.0::", "1$1234567890:0.::"},
		},
		{
			"preferences", matchPreferenceFlags, `^\{"[A-Za-z][A-Za-z0-9_-]*":(?:true|false)(?:,"[A-Za-z][A-Za-z0-9_-]*":(?:true|false))+\}$`,
			[]string{`{"a":true,"B":false}`, `{"a_1-":false,"Z":true,"Z":true}`},
			[]string{`{}`, `{"a":true}`, `{"a":true, "b":false}`, `{"1":true,"b":true}`, `{"a":True,"b":true}`},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			re := regexp.MustCompile(tc.pattern)
			check := func(s string) bool {
				t.Helper()
				want := re.MatchString(s)
				if got := tc.match(s); got != want {
					t.Fatalf("%q: got %t, want %t", s, got, want)
				}
				return want
			}
			for _, s := range append(tc.invalid, "") {
				if check(s) {
					t.Fatalf("invalid seed accepted: %q", s)
				}
			}
			for _, s := range tc.valid {
				if !check(s) {
					t.Fatalf("valid seed rejected: %q", s)
				}
				check(s + "\n")
				for i := range len(s) {
					check(s[:i] + s[i+1:])
					check(s[:i] + s[i:i+1] + s[i:])
					for _, c := range []byte("0Az-_.|$:/\x00\xff") {
						check(s[:i] + string([]byte{c}) + s[i+1:])
					}
				}
			}
			if n := testing.AllocsPerRun(100, func() {
				for _, s := range tc.valid {
					tc.match(s)
				}
			}); n != 0 {
				t.Fatalf("allocated %g times", n)
			}
		})
	}
}

func TestHTTPMetadataRequiresCompleteField(t *testing.T) {
	const record = "1728351411000%7C1%7C1728351412000%7C%7C"
	for _, tc := range []struct {
		loc         ParamLocation
		name, value string
	}{
		{LocCookie, "metrics", record + "%"},
		{LocCookie, "metrics", record + "%0a"},
		{LocCookie, "visitor", `"8d0e5c35c8ec4219"suffix`},
		{LocCookie, "visitor", `"8d0e5c35c8ec4219%00"`},
		{LocCookie, "metrics", strings.ReplaceAll(record, "%7C", "%257C")},
		{LocCookie, "id%0a", record},
		{LocCookie, "__proto__", record},
		{LocCookie, "name..path", record},
		{LocQuery, "select", "Espa%C3%B1a"},
		{LocCookie, "_overflow", record},
		{LocQuery, "metrics", record},
		{LocHeader, "if-none-match", `"6695721d-976" extra`},
		{LocHeader, "if-modified-since", "Wed, 31 Feb 2015 07:28:00 GMT"},
		{LocQuery, "name", "awww%F1tn"},
		{LocQuery, "name", "Espa%C3%B1a%00"},
		{LocQuery, "name", "Espa%C3%B1a%F1"},
		{LocBody, "name", "Espa%C3%B1a"},
	} {
		var metadata httpMetadata
		slot := ParamSlot{Location: tc.loc, Name: tc.name, Value: tc.value}
		if metadata.matches(&slot, ClassCMDi, &FlowDissection{}, nil) {
			t.Errorf("unexpected metadata match on %s/%s %q", tc.loc, tc.name, tc.value)
		}
	}
	var metadata httpMetadata
	slot := ParamSlot{Location: LocCookie, Name: "metrics", Value: record}
	for _, dim := range []int{DimPrimCmdBinOS, DimReconScannerSignal, DimEvasionUnicodeSplit, Dim2xShortProbeRisk, Dim2xSubURLAuthorityRisk} {
		slot.Vec2x[dim] = 1
		if metadata.matches(&slot, ClassCMDi, &FlowDissection{}, nil) {
			t.Errorf("metadata overrode evidence from dimension %d", dim)
		}
		slot.Vec2x[dim] = 0
	}
}

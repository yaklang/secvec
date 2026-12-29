package secvec_tests

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestLiteralAndHeaderTrackIsolation(t *testing.T) {
	for _, inputCase := range actionInputs(t) {
		for _, tc := range []struct {
			input        string
			flag         string
			raw, decoded bool
		}{
			{"{count} / {total} files", "quantity_label", true, false},
			{"%7Bcount%7D%20%2F%20%7Btotal%7D%20files", "quantity_label", false, false},
			{"  \"time\":\"2025-01-02T03:04:05Z\"", "clock_member", true, false},
			{"%22time%22:%222025-01-02T03:04:05Z%22", "clock_member", false, false},
			{"x\r\nLocation: /", "crlf_synth_header", false, false},
			{"x%0D%0ALocation%3A /", "crlf_synth_header", false, true},
			{"x%0D%0AX-Test%3A abc", "crlf_synth_header", false, true},
			{"x\r\nX-Test: abc", "crlf_synth_header", false, false},
		} {
			b := []byte(tc.input)
			inputCase.read(t, b, func(a ragel.FlowActions) {
				raw, decoded := namedFlag(t, a, ragel.TrackRaw, tc.flag), namedFlag(t, a, ragel.TrackDecoded, tc.flag)
				if raw != tc.raw || decoded != tc.decoded || namedFlag(t, a, ragel.TrackBase64, tc.flag) {
					t.Errorf("%q: got raw=%v decoded=%v, want raw=%v decoded=%v", tc.input, raw, decoded, tc.raw, tc.decoded)
				}
			})
		}
	}
}

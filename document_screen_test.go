package secvec

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

// A cheap HTTP screen may admit non-documents. It must never discard a
// nonzero lexer result, even if only the decoded track has the syntax.
func checkScreenDocument(t *testing.T, data []byte) {
	var regex regexDefTrackState
	var log configLogTrackState
	rx, lg := regex.evalBytes(data), log.evalBytes(data)
	trim := ragel.TrackTrimStats{FirstNonWS: -1}
	for i, b := range data {
		if trimWSLUT[b] {
			continue
		}
		if trim.FirstNonWS < 0 {
			trim.FirstNonWS, trim.FirstByte = i, b
		}
		trim.LastNonWS, trim.LastByte = i, b
	}
	mask := computeBytePresenceMask(data)
	for _, decoded := range []bool{false, true} {
		var st ragel.StreamStats
		if decoded {
			st.HasDecoded, st.NormTrim, st.NormByteMask = true, trim, mask
		} else {
			st.RawTrim, st.RawByteMask = trim, mask
		}
		if rx != 0 && st.HasAnyActiveByte(decoded, &maskRegexRuleCand) && !possibleRegexDocument(&st, decoded, data) {
			t.Fatalf("discarded regex/rule score %d (decoded %t) in %q", rx, decoded, data)
		}
		if lg != 0 && st.HasAnyActiveByte(decoded, &maskCfgLogCand) && !possibleLogDocument(&st, decoded) {
			t.Fatalf("discarded log score %d (decoded %t) in %q", lg, decoded, data)
		}
	}
}

var screenDocumentSeeds = []string{
	"^abc.*$", " /ab+/i ", "\vM/ab{3}/g", "(?i)word.*", "[0-9]{1,3}", "(?i)(?:cat|dog)",
	"regex: /abc*/i", "- pattern: 'm/dogs?/'", "rule example { strings: $a = \"hello\" condition: $a }",
	"alert http any any -> any any (msg:\"sample\"; sid:1;)", `SecRule ARGS "contains" "id:7,deny"`,
	"level=info component=worker msg=ready", "ts=2025-01-01T10:20:30Z msg=ready",
	"2025-01-01T00:00:00Z INFO started", "Jan  1 10:20:30 host app: started",
	"[debug] event: finished successfully", "[app]\nhost = localhost\nport = 80", `app=true\nport=80\nlang=en`,
	"Mozilla/5.0 (Example; Browser) Version/5.0",
	"https://example.test/path?q=blue+sky", "/public/images/image.png",
}

func TestScreenDocument(t *testing.T) {
	for _, seed := range screenDocumentSeeds {
		for _, prefix := range []string{"", " \t\v\f", "\r\n"} {
			checkScreenDocument(t, []byte(prefix+seed))
		}
	}
}

func FuzzScreenDocument(f *testing.F) {
	for _, seed := range screenDocumentSeeds {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) <= 32768 {
			checkScreenDocument(t, data)
		}
	})
}

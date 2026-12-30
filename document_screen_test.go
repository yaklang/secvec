package secvec

import (
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

// The document prefilter may admit non-documents. It must never discard a
// nonzero lexer result, even if only the decoded track has the syntax.
func checkScreenDocument(t *testing.T, data []byte) {
	rx, lg := secVecRuleDocSchema.EvalBytes(data).Score, secVecConfigLogSchema.EvalBytes(data).Score
	trim := ragel.TrackTrimStats{FirstNonWS: -1}
	spaces := 0
	for i, b := range data {
		if trimWSLUT[b] {
			spaces++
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
			st.HasDecoded, st.NormTrim, st.NormByteMask, st.NormSpaces = true, trim, mask, spaces
		} else {
			st.RawTrim, st.RawByteMask, st.Spaces = trim, mask, spaces
		}
		if rx != 0 && st.HasAnyActiveByte(decoded, &maskRegexRuleCand) && !possibleRegexDocument(&st, decoded, data) {
			t.Fatalf("discarded regex/rule score %d (decoded %t) in %q", rx, decoded, data)
		}
		if lg != 0 && st.HasAnyActiveByte(decoded, &maskCfgLogCand) && !possibleLogDocument(&st, decoded, data) {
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
	"test - - [1/May/2026] \"GET / HTTP/1.1\" 200 20",
	"Oct 12 12:23:34 host svc: ready", "time=2026-05-02T12:00:00Z component=main",
	"regex: '^example.*$'", "name: labels\npattern: /a*/i", "regex: '[0-9]{2}'",
	"# first\nnAmE: sample\npattern: /a*/i", "- PCRE: /go+/i", "description: data\nregex: '^label.*$'",
	"alert http any any -> any any (sid:7; rev:1;)", "DROP tcp any any -> any any (sid:7; rev:1;)",
	"PASS udp any any -> any any (sid:7; rev:1;)", "reject ip any any -> any any (sid:7; rev:1;)",
	"regex: (?i)(?:cat|dog)", "m/^test/", "/[abc]/", "m/[0-9]/", " /[a-z]+/i ",
	"https://example.test/path?q=blue+sky", "/public/images/image.png",
	"port=8000" + strings.Repeat(" ", 65) + "host=local" + strings.Repeat(" ", 65) + "active=true",
	"port=8000" + strings.Repeat("\t", 65) + "host=local" + strings.Repeat("\t", 65) + "active=true",
}

func TestScreenDocument(t *testing.T) {
	for _, seed := range screenDocumentSeeds {
		for _, prefix := range []string{"", " \t\v\f", "\r\n"} {
			checkScreenDocument(t, []byte(prefix+seed))
		}
	}
}

func TestScreenDocumentPendingWhitespace(t *testing.T) {
	for _, ws := range []string{" ", "\t", "\v", "\r", "\f"} {
		for _, count := range []int{configPendingSpace, configPendingSpace + 1} {
			gap := strings.Repeat(ws, count)
			data := []byte("port=8000" + gap + "host=local" + gap + "active=true")
			// Vertical tab and form feed can still invalidate a directive
			// after a line break. Compare them with the full lexer below.
			if ws == " " || ws == "\t" || ws == "\r" {
				if got := secVecConfigLogSchema.EvalBytes(data).Score; (got > 0) != (count > configPendingSpace) {
					t.Fatalf("pending %d %q bytes, full lexer score %d", count, ws, got)
				}
			}
			checkScreenDocument(t, data)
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

// Use actual scan metadata, including the trim and whitespace counters
// on a decoded track. A negative gate must imply a zero full lexer score.
func TestDocumentGatesOnScanTracks(t *testing.T) {
	e := getRulesEngine()
	p := e.prog
	sc, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	opts := ragel.StreamOptions{CollectMorphology: true, EnableInlineDecode: true, SkipLegacyMaterialize: true}
	for _, seed := range screenDocumentSeeds {
		text := "\t " + seed + " \r\n"
		for _, input := range []string{text, url.PathEscape(text)} {
			data := []byte(input)
			if _, err := p.ScanStream(data, 0, opts, sc); err != nil {
				t.Fatal(err)
			}
			st := &sc.Stats
			for _, decoded := range []bool{false, true} {
				if decoded {
					if !st.HasDecoded {
						continue
					}
					data = sc.NormBytes()
				}
				track := ragel.TrackRaw
				if decoded {
					track = ragel.TrackDecoded
				}
				if trackRegexDocument(sc, st, decoded, data) != possibleRegexDocument(st, decoded, data) ||
					trackLogDocument(sc, st, decoded, data, true) != possibleLogDocument(st, decoded, data) {
					t.Fatalf("document anchors differ from independent window on track %d", track)
				}
				if got, want := sc.TrackReg(track, e.regs.regexRuleScore), secVecRuleDocSchema.EvalBytes(data).Score; got != want {
					t.Fatalf("regex EOF score %d, want %d, decoded=%v", got, want, decoded)
				}
				if got, want := sc.TrackReg(track, e.regs.cfgLogScore), secVecConfigLogSchema.EvalBytes(data).Score; got != want {
					t.Fatalf("log EOF score %d, want %d, decoded=%v", got, want, decoded)
				}
				if st.HasAnyActiveByte(decoded, &maskRegexRuleCand) && !possibleRegexDocument(st, decoded, data) && secVecRuleDocSchema.EvalBytes(data).Score != 0 {
					t.Fatalf("discarded regex score for %q, decoded=%v", input, decoded)
				}
				if st.HasAnyActiveByte(decoded, &maskCfgLogCand) && !possibleTrackLog(sc, decoded, data, e.flags.logEscapedSpace) && secVecConfigLogSchema.EvalBytes(data).Score != 0 {
					t.Fatalf("discarded log score for %q, decoded=%v", input, decoded)
				}
			}
		}
	}
}

// An escape in a JSON string can synthesize a line break or shift
// a log prefix. Reuse one scratch across active and inactive inputs.
func TestEscapedLogGate(t *testing.T) {
	e := getRulesEngine()
	sc, err := e.prog.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	opts := ragel.StreamOptions{CollectMorphology: true, EnableInlineDecode: true, MaxDecodeBytes: 3 * configLogByteLimit, SkipLegacyMaterialize: true}
	conf := `port=8000\nhost=local\nactive=true`
	block := strings.Repeat(conf+`\n`, configJSONByteLimit/len(conf)+1)
	block = block[:configJSONByteLimit]
	for _, tc := range []struct {
		line string
		keep bool
	}{
		{conf, true},
		{`{\"event\":\"summary\",\"area\":\"us\"}`, false},
		{`\t[info] service: \"task is ready\"`, true},
		{`2026-05-01T10:22:33.523Z`, false},
		{`2026-05-01T10:22:33.523Z INFO ready`, true},
		// Escaped quotes can shift the two separators that the bracketed
		// timestamp lexer checks even without an escaped line break.
		{`[20\"a-xx-12T00:00:00Z] entry at launch`, true},
		{`[2026-05-01T10:22:33Z] entry at launch`, true},
		{`Jun 12 12:34:56 host service: \"good\"`, true},
		{`local - [date] \"GET / HTTP/2\" 200`, true},
		{block, true},
		{block + "x", false},
		{strings.Repeat("x", configLogByteLimit) + "\nhost=local\nport=8000", false},
	} {
		for _, esc := range []bool{false, true} {
			line := tc.line
			if esc {
				line = url.PathEscape(line)
				if line == tc.line {
					continue
				}
			}
			data := []byte(line)
			if _, err := e.prog.ScanStream(data, 0, opts, sc); err != nil {
				t.Fatal(err)
			}
			if esc {
				if !sc.Stats.HasDecoded {
					t.Fatalf("missing decoded log view for %d bytes", len(data))
				}
				data = sc.NormBytes()
			}
			got := possibleTrackLog(sc, esc, data, e.flags.logEscapedSpace)
			score := secVecConfigLogSchema.EvalBytes(data).Score
			if !got && score != 0 || !esc && (got != tc.keep || (score > 0) != tc.keep) {
				t.Fatalf("prefix=%q len=%d decoded=%t gate=%t full=%d", data[:min(32, len(data))], len(data), esc, got, score)
			}
		}
	}
}

func TestStructuredLogLineWindows(t *testing.T) {
	const stamp = "2026-01-02T03:04:05Z"
	pad := strings.Repeat("x", 180)
	for _, tc := range []struct {
		line string
		want bool
	}{
		{stamp + strings.Repeat("x", 64-len(stamp)-5) + " INFO ready", true},
		{stamp + strings.Repeat("x", 65-len(stamp)-5) + " INFO ready", false},
		{stamp + pad + " - [date] \"GET / HTTP/1.1\" 200", true},
		{stamp + " - [date] " + pad + " HTTP/2\" 200", true},
		{"Ts=2026 " + pad + " MSG=ready", true},
		{"[2026-01-02 " + pad + " HTTP/2", true},
		{"[2026-01-02 " + pad + "Z] ready", false},
		{"[info] " + pad + ": ok", true},
		{"Jan  1 10:20:30 " + pad + ": ok", true},
	} {
		checkScreenDocument(t, []byte(tc.line))
		if got := secVecConfigLogSchema.EvalBytes([]byte(tc.line)).Score > 0; got != tc.want {
			t.Errorf("match %t for %q", got, tc.line)
		}
	}
}

func TestDocumentSpaceOverflowAlignment(t *testing.T) {
	for offset := 0; offset < 2*configPendingSpace; offset++ {
		for _, ws := range []string{" ", "\t", "\r", "\v", "\f"} {
			line := strings.Repeat("a", offset) + strings.Repeat(ws, configPendingSpace+1)
			if !possibleSpaceOverflow([]byte(line)) {
				t.Fatalf("missed %q gap at %d", ws, offset)
			}
		}
	}
}

// Standalone lexer tests deliberately supply no stream projection.
func possibleRegexDocument(st *ragel.StreamStats, decoded bool, data []byte) bool {
	return trackRegexDocument(nil, st, decoded, data)
}
func possibleLogDocument(st *ragel.StreamStats, decoded bool, data []byte) bool {
	return trackLogDocument(nil, st, decoded, data, true)
}

// Independent byte-level oracle for the demand and prefilter tests.
// Never linked by a serving executable.
func trackRegexDocument(sc *ragel.Scratch, st *ragel.StreamStats, decoded bool, data []byte) bool {
	trim, mask := &st.RawTrim, &st.RawByteMask
	if decoded {
		trim, mask = &st.NormTrim, &st.NormByteMask
	}
	active := mask
	if decoded && !st.HasDecoded {
		active = &st.RawByteMask
	}
	need := regexDemand(len(data), trim, mask, active)
	if need == 0 || need == docLex {
		return need == docLex
	}
	return need.atOrigin(sc, decoded, data, trim.FirstNonWS)
}

// A run of 65 whitespace bytes contains a complete four-byte probe
// starting at a multiple of 62, even when the run begins just after a
// probe. A hit only enables the full lexer, which resolves the actual gap.
func possibleSpaceOverflow(data []byte) bool {
	// Keep lookahead bounded by the raw lexer budget. Oversize
	// documents may still contain a short block after trimming.
	if len(data) > configLogByteLimit+configPendingSpace {
		return true
	}
	const stride = configPendingSpace + 1 - 3
	for i := 0; i <= len(data)-4; i += stride {
		if trimWSLUT[data[i]] && trimWSLUT[data[i+1]] && trimWSLUT[data[i+2]] && trimWSLUT[data[i+3]] {
			return true
		}
	}
	return false
}

func possibleTrackLog(sc *ragel.Scratch, decoded bool, data []byte, escapedWS ragel.FlagID) bool {
	tr := ragel.TrackRaw
	if decoded {
		tr = ragel.TrackDecoded
	}
	return trackLogDocument(sc, &sc.Stats, decoded, data, sc.TrackHasFlag(tr, escapedWS))
}

func trackLogDocument(sc *ragel.Scratch, st *ragel.StreamStats, decoded bool, data []byte, escapedSpace bool) bool {
	trim, mask, spaces, maxWS := &st.RawTrim, &st.RawByteMask, st.Spaces, st.RawMaxWSRun
	hasStats := st.BytesTotal > 0
	if decoded {
		trim, mask, spaces, maxWS = &st.NormTrim, &st.NormByteMask, st.NormSpaces, st.NormMaxWSRun
		hasStats = st.HasDecoded && st.NormLen > 0
	}
	need := logDemand(len(data), spaces, trim, mask, escapedSpace)
	gapHit := false
	if need&docGap != 0 {
		if hasStats {
			gapHit = possibleSpaceOverflowStats(len(data), maxWS)
		} else {
			gapHit = possibleSpaceOverflow(data)
		}
	}
	if need == docLex || gapHit {
		return true
	}
	if need&^docGap == 0 {
		return false
	}
	line := data[trim.FirstNonWS:]
	switch need &^ docGap {
	case docDate:
		return line[4] == '-' && line[7] == '-' && line[13] == ':' && line[16] == ':'
	case docTime, docLevel:
		return need.atOrigin(sc, decoded, data, trim.FirstNonWS)
	default:
		return line[3] == ' ' && line[6] == ' ' && line[9] == ':' && line[12] == ':'
	}
}

func (need documentDemand) atOrigin(sc *ragel.Scratch, decoded bool, data []byte, start int) bool {
	if sc != nil {
		tr := ragel.TrackRaw
		if decoded {
			tr = ragel.TrackDecoded
		}
		if ok, known := need.anchored(sc.ProjectLiterals(tr, len(data))); known {
			return ok
		}
	}
	return documentDemand(independentDocumentHead.Read(data[start:]))&need != 0
}

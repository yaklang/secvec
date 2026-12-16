package secvec

import "github.com/yaklang/minirehs/ragel"

// Short standalone values sometimes contain a complete assignment or
// request target. Reuse the two track indexes. A byte transformed into a
// delimiter must not be mistaken for a boundary in the original field.
func indexArgument(b []byte) bool {
	if len(b) < 12 || len(b) > 3*ragel.MaxLayoutBytes {
		return false
	}
	return isASCIIAlphaByte(b[0]) || b[0] == '/' || b[0] == '`'
}

type argumentLayout struct {
	b    []byte
	runs ragel.RunIndex
}

func (t argumentLayout) at(i int) literalRun {
	a, z, n, ok := t.runs.Run(i)
	if !ok {
		return literalRun{}
	}
	v := literalRun{text: t.b[a:z], digits: n}
	if z < len(t.b) {
		v.after = t.b[z]
	}
	return v
}

func (t argumentLayout) mark(i int) int {
	_, z, _, ok := t.runs.Run(i)
	if !ok {
		return -1
	}
	return z
}

// Read a name immediately before '='. Do not cross a second value,
// an empty name component or a quoted key.
func (t argumentLayout) key(i int) (int, bool) {
	if i < 0 || t.at(i).after != '=' {
		return 0, false
	}
	return t.keyStart(i)
}

func (t argumentLayout) keyStart(i int) (int, bool) {
	for len(t.at(i).text) > 0 {
		if i == 0 || t.at(i-1).after == '&' || t.at(i-1).after == '?' {
			a, _, _, ok := t.runs.Run(i)
			return a, ok && t.at(i).name()
		}
		if c := t.at(i - 1).after; c != '_' && c != '-' {
			break
		}
		i--
	}
	return 0, false
}

// Require the exact name and '=' boundary in the source as well as in
// the projection. A decoded separator can't introduce a second field.
func (t argumentLayout) boundKey(sc *ragel.Scratch, tr ragel.TrackKind, raw []byte, eq int) bool {
	key, ok := t.key(eq)
	return ok && t.boundName(sc, tr, raw, key, eq)
}

func (t argumentLayout) boundName(sc *ragel.Scratch, tr ragel.TrackKind, raw []byte, key, eq int) bool {
	stop := t.mark(eq)
	if stop <= key || stop-key > 40 {
		return false
	}
	lo, hi, ok := sc.TrackRawRange(tr, key, stop+1)
	return ok && hi-lo == stop+1-key && raw[hi-1] == '=' &&
		(key == 0 && lo == 0 || key > 0 && lo > 0 && raw[lo-1] == t.b[key-1])
}

// Match a language command line with its corresponding execute-code
// option. An interpreter name or ordinary option alone is not evidence.
func codeOption(name, option []byte) bool {
	if len(option) != 1 {
		return false
	}
	switch option[0] {
	case 'e':
		return httpEqualFold(name, "perl") || httpEqualFold(name, "ruby") || httpEqualFold(name, "node")
	case 'c':
		return httpEqualFold(name, "python") || httpEqualFold(name, "python3") || httpEqualFold(name, "sh") || httpEqualFold(name, "bash") || httpEqualFold(name, "zsh")
	case 'r':
		return httpEqualFold(name, "php")
	}
	return false
}

// The command substitution must contain a closed quoted program. Keep
// both quotes, the option and the closing tick in the same scalar.
// The return value is the byte after the second tick.
func (t argumentLayout) substitution(i int, bound bool) int {
	cmd, dash, option, q := t.at(i+1), t.at(i+2), t.at(i+3), t.at(i+4)
	if cmd.after != ' ' || dash.after != '-' || len(dash.text) != 0 || option.after != ' ' || !codeOption(cmd.text, option.text) ||
		len(q.text) != 0 || q.after != '"' && q.after != '\'' {
		return 0
	}
	content := false
	for j := i + 5; j < t.runs.Len(); j++ {
		a := t.at(j)
		content = content || a.name()
		switch a.after {
		case q.after:
			tick := t.at(j + 1)
			if !content || len(tick.text) != 0 || tick.after != '`' {
				return 0
			}
			// An isolated pair of ticks could just be Markdown.
			// Without a binding require a scalar attached to it.
			for k := j + 2; k < t.runs.Len(); k++ {
				tail := t.at(k)
				switch tail.after {
				case 0, '&':
					if !bound && len(tail.text) == 0 {
						return 0
					}
					return t.mark(j+1) + 1
				case '.', '-', '_', '%':
				default:
					return 0
				}
			}
			return 0
		case 0, '`', '\\', '&', '\r', '\n':
			return 0
		}
	}
	return 0
}

// A form field can carry an output statement as its entire decoded
// value. Require a call with a single quoted scalar and its terminator.
// This never applies to standalone source text or quoted documentation.
func (t argumentLayout) outputCall(i int) int {
	op, callee, q := t.at(i), t.at(i+1), t.at(i+2)
	if op.after != ' ' || !(httpEqualFold(op.text, "echo") || httpEqualFold(op.text, "print")) ||
		!callee.name() || callee.after != '(' || len(q.text) != 0 || q.after != '\'' && q.after != '"' {
		return 0
	}
	for j := i + 3; j < t.runs.Len(); j++ {
		a := t.at(j)
		if len(a.text) == 0 {
			return 0
		}
		if a.after == '-' || a.after == '_' || a.after == '.' {
			continue
		}
		if a.after != q.after {
			return 0
		}
		close, semi, end := t.at(j+1), t.at(j+2), t.at(j+3)
		if len(close.text) != 0 || close.after != ')' || len(semi.text) != 0 || semi.after != ';' ||
			len(end.text) != 0 || end.after != 0 && end.after != '&' {
			return 0
		}
		return t.mark(j+2) + 1
	}
	return 0
}

// A bare utility name is also a valid host label. Require the same
// pipeline and argument-free command roles as the HTTP token grammar,
// occupying an entire address field in a request target.
func (t argumentLayout) addressPipeline(eq int) int {
	pipe, cmd := t.at(eq+1), t.at(eq+2)
	if pipe.after != '|' || len(pipe.text) != 0 || cmd.after != 0 && cmd.after != '&' {
		return 0
	}
	start, ok := t.key(eq)
	if !ok {
		return 0
	}
	name := t.b[start:t.mark(eq)]
	if !httpEqualFold(name, "host") && !httpEqualFold(name, "hostname") && !httpEqualFold(name, "ip") &&
		!httpEqualFold(name, "ip_address") && !httpEqualFold(name, "ipaddress") && !httpEqualFold(name, "domain") {
		return 0
	}
	switch string(cmd.text) {
	case "ls", "dir", "whoami", "pwd", "uname", "netstat", "ifconfig", "ipconfig":
		return t.mark(eq + 2)
	}
	return 0
}

func (s *payloadStream) argumentWitness(r *PayloadDetection) bool {
	if r.Alert || r.Prediction.AllowlistVetoed || s.sum.inCodeFence || len(s.raw) != len(s.bytes) || !indexArgument(s.raw) {
		return false
	}
	sc := s.ws.sc
	st := &sc.Stats
	pipe := st.Freq['|'] != 0 || st.HasDecoded && st.NormByteMask[1]&(1<<('|'&63)) != 0
	target := pipe && s.raw[0] == '/' && st.Freq['?'] == 1 && st.Freq['#'] == 0 && st.Freq[' '] == 0
	form := pipe && isASCIIAlphaByte(s.raw[0]) && st.Freq['='] >= 2 && st.Freq['&'] > 0 &&
		st.Freq['.'] >= 2 && st.Freq['?']+st.Freq['#']+st.Freq[' '] == 0
	if st.BytesTotal != len(s.raw) || st.HasFences || st.NullBytes+st.HighBytes+st.Ctrls+st.B64Len != 0 ||
		st.Freq['`'] < 2 && st.URLEncBytes == 0 && !target && !form {
		return false
	}
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		data := s.bytes
		if tr == ragel.TrackDecoded {
			if !st.HasDecoded || st.URLEncBytes == 0 || st.NormHighBytes != 0 || st.NestedLayers != 1 || st.QueryPlusDecoded {
				continue
			}
			data = sc.NormBytes()
		}
		t := argumentLayout{data, sc.TrackRuns(tr)}
		if t.runs.Len() < 5 || t.runs.Len() < 7 && !target || sc.TrackTotalFenceToggles(tr) != 0 {
			continue
		}
		eq := -1
		var file fileTransition
		paired := form
		path, query := false, false
		for i := 0; i < t.runs.Len(); i++ {
			a := t.at(i)
			var begin, end int
			var family, role string
			switch a.after {
			case '=':
				eq = i
				if paired {
					paired = file.observe(t, sc, tr, s.raw, i)
				}
				if !query {
					continue
				}
				begin = t.mark(i) + 1
				if target && begin < len(data) && data[begin] == '|' {
					end = t.addressPipeline(i)
					family, role = ClassCMDi, "address_pipeline"
				} else if tr == ragel.TrackDecoded {
					end = t.outputCall(i + 1)
					family, role = ClassCodeWebShell, "bound_output_call"
				}
			case '`':
				if eq < 0 && i != 0 {
					continue
				}
				begin = t.mark(i)
				end = t.substitution(i, eq >= 0)
				family, role = ClassCMDi, "interpreter_substitution"
			case '/', '?':
				eq = -1
				off := t.mark(i)
				lo, hi, ok := sc.TrackRawRange(tr, off, off+1)
				if ok && hi == lo+1 && s.raw[lo] == a.after {
					if a.after == '/' {
						path = true
					} else {
						query = path
					}
				}
				continue
			case '&':
				eq = -1
				continue
			case '.', '-', '_':
				continue
			default:
				eq = -1
				continue
			}
			if end <= begin {
				continue
			}
			if eq >= 0 && !t.boundKey(sc, tr, s.raw, eq) || eq < 0 && begin != 0 {
				continue
			}
			lo, hi, ok := sc.TrackRawRange(tr, begin, end)
			if !ok || role == "bound_output_call" && hi-lo <= end-begin {
				continue
			}
			if role != "interpreter_substitution" && end < len(data) && (hi >= len(s.raw) || s.raw[hi] != '&') {
				continue
			}
			if role == "address_pipeline" && tr == ragel.TrackDecoded &&
				(hi-lo != end-begin+2 || !httpHasPrefixFold(s.raw[lo:hi], "%7c")) {
				continue
			}
			r.Alert, r.Review = true, false
			r.Family, r.Source, r.Risk = family, PayloadFromBehavior, 1
			r.Evidence = PayloadMatch{ByteStart: lo, ByteEnd: hi, Localized: true, Decoded: tr == ragel.TrackDecoded, DominantChain: role}
			return true
		}
		if paired && file.action && file.source {
			r.Alert, r.Review = true, false
			r.Family, r.Source, r.Risk = ClassCodeWebShell, PayloadFromBehavior, 1
			r.Evidence = PayloadMatch{ByteStart: file.start, ByteEnd: file.end, Localized: true, Decoded: tr == ragel.TrackDecoded, DominantChain: "file_type_transition"}
			return true
		}
	}
	return false
}

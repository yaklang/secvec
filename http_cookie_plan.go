package secvec

import "github.com/yaklang/minirehs/ragel"

// Cookie and form values share the assignment grammar. The transport
// chooses the field boundary and the meaning of '+'.
var objectAssignments = func() *ragel.EncodedObjectPlan {
	p, err := ragel.CompileEncodedObjectPlan(ragel.EncodedObjectSpec{
		Prefix: "on", MinSingle: 24, MinRepeated: 40, Limit: maxArgumentBytes,
		SingleVeto: "(", RepeatedVeto: "%+()<>\\;",
	})
	if err != nil {
		panic(err)
	}
	return p
}()

const cookieTerminal ragel.FactID = 1

// A fragment can acquire a terminal role only after a real delimiter.
// The grammar excludes key/value pairs, including a value containing
// these same bytes. The result is only a prerequisite for shell syntax.
func cookieFragmentSchema() ragel.Schema {
	const terminal ragel.Class = 1
	return ragel.Schema{
		Words: []ragel.Word{
			{ID: 1, Text: " ", Match: ragel.WordContains, Class: terminal},
			{ID: 2, Text: "\t", Match: ragel.WordContains, Class: terminal},
			{ID: 3, Text: "whoami", Match: ragel.WordExact, Class: terminal},
			{ID: 4, Text: "printenv", Match: ragel.WordExact, Class: terminal},
		},
		Grammar: ragel.Grammar{Rules: []ragel.Production{
			ragel.When(cookieTerminal, ragel.AllOf(ragel.InRole(ragel.CookieLaterFragment), ragel.HasClass(terminal))),
		}},
	}
}

func compileCookieFields(screen bool) *ragel.CookieGrammar {
	spec := ragel.CookieSpec{
		NameContains:  commonNameWords,
		NameSpecial:   " \t/%<>'\"\x60\x24{}()|\\",
		NameExact:     commonReserved,
		OrphanHeaders: []string{"host", "set-cookie", "location", "transfer-encoding", "content-length"},
	}
	if screen {
		spec.Objects = objectAssignments
		spec.Forms = cookieForms
		spec.MaxValueBytes = 2048
		spec.MaxFormBytes = 256
	}
	schema := ragel.CookieSchema{Fields: spec}
	if screen {
		schema.Fragment = cookieFragmentSchema()
	} else {
		schema.ExtraForms = overflowCookieValue
		schema.MaxExtraBytes = 128
	}
	p, err := ragel.CompileCookieSchema(schema)
	if err != nil {
		panic(err)
	}
	return p
}

var cookieFields, screenCookieFields = compileCookieFields(false), compileCookieFields(true)

var overflowCookieValue = func() *ragel.ASCIIClassifier {
	p, err := ragel.CompileASCIIClassifier([]string{
		"[a-zA-Z0-9_.:+/=~-]+",
		".*(?:\\.\\.|//|gASV|rO0AB).*",
	}, 128)
	if err != nil {
		panic(err)
	}
	return p
}()

func extractCookiePairs(raw, reqBase []byte, reqStr string, pb *httpParamBatch, limit int) (int, bool) {
	var names ragel.CookieNames
	return projectCookiePairs(raw, reqBase, reqStr, pb, limit, &names)
}

func projectCookiePairs(raw, reqBase []byte, reqStr string, pb *httpParamBatch, limit int, names *ragel.CookieNames) (count int, orphanHdrInject bool) {
	cur := pb.cookieGrammar().Read(raw)
	return consumeCookiePairs(raw, reqBase, reqStr, pb, limit, names, &cur)
}

func (pb *httpParamBatch) cookieGrammar() *ragel.CookieGrammar {
	if pb.regions != nil && pb.regions.screen {
		return screenCookieFields
	}
	return cookieFields
}

func consumeCookiePairs(raw, reqBase []byte, reqStr string, pb *httpParamBatch, limit int, names *ragel.CookieNames, cur *ragel.CookieBatch) (count int, orphanHdrInject bool) {
	screen := pb.regions != nil && pb.regions.screen
	var item ragel.CookieEvent
	for cur.Next(&item, names, pb.regions == nil && pb.cookies >= limit) {
		pair := raw[item.Start:item.End]
		if item.Equal <= item.Start {
			if item.OrphanHeader && len(pair) >= 8 {
				orphanHdrInject = true
			}
			pb.stats.CookieFragments++
			if screen {
				pb.current.terminalCommand = !item.First && item.Equal < 0 && fragmentOperation(pair, item.Has(cookieTerminal))
				pb.addBytes(LocCookie, "_raw", reqSliceString(reqBase, reqStr, pair), pair)
				pb.current.terminalCommand = false
				count++
			}
			continue
		}
		if item.Duplicate {
			pb.stats.CookieDuplicates++
		}
		if item.DuplicateUnknown {
			pb.stats.CookieNamesIncomplete = true
		}
		if item.BadName || item.Unbalanced {
			pb.stats.CookieAnomalies++
		}
		count++
		k, value := raw[item.Start:item.Equal], raw[item.Equal+1:item.End]
		embed := value
		if item.NameMatch {
			embed = pair
		}
		if pb.regions == nil {
			if !item.NameMatch && len(value) != 0 && item.ExtraKnown && item.ExtraForms == 1 {
				pb.stats.FilteredCookies++
				continue
			}
			over := pb.cookies >= limit+40
			pb.cookies++
			if over {
				if pb.reserveOverflow(LocCookie, len(k)+len(value), embed) {
					pb.addOverflow(LocCookie, reqSliceString(reqBase, reqStr, k), reqSliceString(reqBase, reqStr, value), embed)
					pb.current.formPlus = false
				}
				continue
			}
		}
		if item.NameMatch {
			pb.current.component = httpPair
		}
		if item.Value.Known && pb.views != nil && len(value) >= 5 && int(pb.cookieProjections) < len(pb.views.cookieMask) {
			v := item.Value
			pb.views.cookieMask[pb.cookieProjections] = v.Mask
			pb.cookieProjections++
			pb.current.cookieProjection = pb.cookieProjections
			if v.FormsKnown {
				pb.current.wireForm = formChecked | uint8(v.Forms)
			}
		}
		pb.current.eventCandidate = item.AssignmentDepth == 1
		pb.current.boundEvent = item.AssignmentDepth == 2
		name := reqSliceString(reqBase, reqStr, k)
		pb.addBytes(LocCookie, name, reqSliceString(reqBase, reqStr, value), embed)
		pb.current.cookieProjection = 0
		pb.current.wireForm = 0
		pb.current.eventCandidate = false
		pb.current.boundEvent = false
		pb.current.component = httpValueOnly
		if screen && !item.NameMatch && httpNameShape(item.NameShape).identifier(len(k)) {
			pb.addIdentifier(LocCookie, name)
		}
	}
	return count, orphanHdrInject
}

// These are whole wire-value grammars. A match is only a description of
// syntax. Field role, fragmentation, transform limits and evidence checks
// still decide whether a fast path is allowed.
func compileWireForms(exprs ...string) *ragel.ASCIIClassifier {
	c, err := ragel.CompileASCIIClassifier(exprs, 512)
	if err != nil {
		panic(err)
	}
	return c
}

const (
	formAnalytics uint8 = 1 << iota
	formFBDot
	formQuotedHex
	formHexParts
	formKeyHex
	formPadded
	formSensor
)

// Zero, one or two terminal padding bytes per token. Separators are
// grammatical boundaries, including the empty token at either end.
const paddedPart = `[a-zA-Z0-9+/_-]*={0,2}`

var cookieForms = compileWireForms(
	`G[AS][12]\.[0-9]+(?:\.[0-9]+)*`,
	`fb\.[0-9]{2,}(?:\.[0-9]+)*`,
	`"[a-zA-Z0-9_-]{1,24}=[[:xdigit:]-]+"`,
	`[[:xdigit:]-]{1,40}(?:\|[[:xdigit:]-]{1,40})+`,
	`[a-zA-Z0-9+/_-]{16,}(?i:\?key=|%3fkey%3d)[[:xdigit:]]{16,64}`,
	paddedPart+`(?:~`+paddedPart+`)*`,
	`[[:xdigit:]]{16,64}~`+paddedPart+`(?:[~|]`+paddedPart+`)*`,
)

// wireForm is local to one field in one message. A header and a cookie
// cannot share a field. Never use this memo for a transformed track.
const formChecked = 1 << 7

// Response attributes never join the request index. The counters describe
// spelling and structure only; no value or identifier leaves the cursor.
var responseCookieFields = func() *ragel.SetCookiePlan {
	p, err := ragel.CompileSetCookiePlan(ragel.SetCookieSpec{
		Attributes: []string{"Secure", "HttpOnly", "SameSite", "Path", "Domain", "Expires", "Max-Age", "Partitioned"},
	})
	if err != nil {
		panic(err)
	}
	return p
}()

func (stats *HTTPScanStats) observeSetCookie(raw []byte) {
	stats.SetCookieFields++
	reader := responseCookieFields.Reader()
	var part ragel.SetCookiePart
	for n, ok := reader.Next(raw, true, &part); ok; n, ok = reader.Next(raw, true, &part) {
		raw = raw[n:]
		if part.Control || part.Unbalanced || part.BadName || part.Primary && part.Equal < 0 {
			stats.SetCookieAnomalies++
		}
		if !part.Primary && part.End > part.Start {
			stats.SetCookieAttributes++
			if part.Duplicate {
				stats.SetCookieDuplicateAttributes++
			}
		}
	}
}

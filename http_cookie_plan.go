package secvec

import (
	"regexp"
	"strings"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
)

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

const (
	cookieTerminal ragel.FactID = iota + 1
	cookieCompoundCue
	cookieSimple
	cookieDelay
	cookieJoined
	cookieStaged
	cookieRedirect
	cookieLaunch
	cookiePrefixedJoin
	cookieWrapper
	cookiePing
	cookieTransfer
	cookieDynamicHead
	cookieNice
	cookieBuffer
	cookieLock
	cookieMake
	cookieScript
	cookieParallel
	cookieDetached
	cookieJoinName
	cookieJoinBalanced
	cookieJoinInert
	cookieHostComplete
	cookieHostLetter
	cookieHostIPv4
	cookieReferenceComplete
	cookieNiceBody
	cookieBufferBody
	cookieLockBody
	cookieMakeBody
	cookieScriptBody
	cookieParallelBody
	cookieDetachedBody
)

// The first separator in programWord is SP or HTAB. trimScalar applies
// only to the remaining operands. shellOperation uses SP and HTAB throughout.
const (
	fragmentLaunchHead = `[A-Za-z_/][^\x00-\x20\x7f|&'"#\x60]*[ \t]`
	fragmentTrim       = `[\x09-\x0d ]*`
	fragmentGap        = `[ \t]` + fragmentTrim
	fragmentBin        = `(?:(?:/usr)?/bin/)?`
	fragmentFile       = `/[a-zA-Z0-9_/.-]*`
	fragmentStageFile  = `/(?:tmp|var/tmp|dev/shm)/[a-zA-Z0-9_/.-]*[a-zA-Z0-9_.-]`
	fragmentSimple     = fragmentBin + `(?:id|whoami|hostname|pwd|groups|env|uname(?:[ \t]+-[a-zA-Z])?|printenv(?:[ \t]+[a-zA-Z][a-zA-Z0-9_]*)?|ls(?:[ \t]+-[a-zA-Z]+)?(?:[ \t]+` + fragmentFile + `)?)`
	fragmentLetterRun  = `[A-Za-z'"]`
	fragmentQuotedPart = `(?:'[A-Za-z]*'|"[A-Za-z]*")`
	fragmentJoinedWord = `(?:` + fragmentLetterRun + "+" + fragmentQuotedPart + fragmentLetterRun + "*|" + fragmentQuotedPart + fragmentLetterRun + "+)"

	// One leading '|' and/or a leading eval word can trim the remainder.
	// A semicolon already ended this Cookie fragment.
	fragmentJoinPrefix = `(?:\|` + fragmentTrim + `(?:eval` + fragmentGap + `)?|eval` + fragmentGap + `)`

	// A pair containing '=' cannot commit as an orphan. That excludes
	// assignment operands; all remaining stagedMutation shapes are regular.
	fragmentCopyArgs     = fragmentGap + `(?:` + fragmentStageFile + fragmentGap + fragmentFile + `|` + fragmentFile + fragmentGap + fragmentStageFile + `)`
	fragmentChangeArgs   = fragmentGap + `(?:-[A-Za-z]{1,5}` + fragmentGap + `)?` + fragmentStageFile
	fragmentStage        = fragmentBin + `(?:(?:mv|cp)` + fragmentCopyArgs + `|(?:touch|mkdir|rmdir|rm)` + fragmentChangeArgs + `)` + fragmentTrim
	fragmentRedirectTail = fragmentTrim + `>` + fragmentTrim + fragmentStageFile + fragmentTrim
	fragmentRedirect     = fragmentTrim + fragmentSimple + fragmentRedirectTail

	// Only these classes survive arbitrary (including non-ASCII) suffixes.
	cookiePrefixes = cookieLinkedPrefix | 1<<(cookieLaunch-cookieSimple) | 1<<(cookieWrapper-cookieSimple) | 1<<(cookiePing-cookieSimple) | 1<<(cookieTransfer-cookieSimple) | 1<<(cookieDynamicHead-cookieSimple) |
		((1<<(cookieDetached-cookieNice+1))-1)<<(cookieNice-cookieSimple)
)

var cookieFragmentForms = compileCookiePrimary(
	fragmentSimple,
	`sleep`+fragmentGap+`[0-9]+`+fragmentTrim,
	fragmentJoinedWord,
	fragmentStage,
	fragmentRedirect,
	// A first '|' or '&' cannot finish launchProgram: no pipe has
	// been opened and downloadPipe needs a prior operand. Before the
	// first gap, step rejects quotes (no assignment), '#' and backticks.
	// The remaining operand is deliberately opaque to this prefix.
	fragmentLaunchHead,
	fragmentJoinPrefix+fragmentJoinedWord+fragmentTrim,
	fragmentBin+`(?:nice|stdbuf|flock|make|script|ssh|parallel|nohup)[ \t]`,
	`(?i:ping)[ \t]`,
	`\$?\{`+fragmentBin+`(?:curl|wget),`,
	// Never exclude paths, versioned interpreters or native extensions.
	`(?:/(?:usr/)?bin/|[A-Za-z]:[/\\]|(?:pypy|python|perl)[0-9][0-9.]*[ \t]|(?i:[a-z0-9]+\.exe)[ \t])`,
	fragmentBin+`nice[ \t]`, fragmentBin+`stdbuf[ \t]`, fragmentBin+`flock[ \t]`, fragmentBin+`make[ \t]`,
	fragmentBin+`script[ \t]`, fragmentBin+`parallel[ \t]`, fragmentBin+`nohup[ \t]`,
)

// A fragment can acquire a terminal role only after a real delimiter.
// The grammar excludes key/value pairs, including a value containing
// these same bytes. The result is only a prerequisite for shell syntax.
func cookieFragmentSchema() ragel.Schema {
	const (
		terminal ragel.Class = 1 << iota
		compound
		redirect
		path
		comma
		open
		closeList
	)
	return ragel.Schema{
		Words: []ragel.Word{
			{ID: 1, Text: " ", Match: ragel.WordContains, Class: terminal | compound},
			{ID: 2, Text: "\t", Match: ragel.WordContains, Class: terminal | compound},
			{ID: 3, Text: "whoami", Match: ragel.WordExact, Class: terminal},
			{ID: 4, Text: "printenv", Match: ragel.WordExact, Class: terminal},
			// A bare word cannot complete an unwrapped launch at EOF.
			// '=' and ';' are framing. Preserve the remaining separators.
			{ID: 5, Text: "|", Match: ragel.WordContains, Class: compound},
			{ID: 6, Text: "&", Match: ragel.WordContains, Class: compound},
			{ID: 7, Text: ">", Match: ragel.WordContains, Class: redirect},
			{ID: 8, Text: "/", Match: ragel.WordContains, Class: path},
			{ID: 9, Text: ",", Match: ragel.WordContains, Class: comma},
			{ID: 10, Text: "{", Match: ragel.WordPrefix, Class: open},
			{ID: 11, Text: "${", Match: ragel.WordPrefix, Class: open},
			{ID: 12, Text: "}", Match: ragel.WordSuffix, Class: closeList},
		},
		Grammar: ragel.Grammar{Rules: []ragel.Production{
			ragel.When(cookieTerminal, ragel.AllOf(ragel.InRole(ragel.CookieLaterFragment), ragel.HasClass(terminal))),
			ragel.When(cookieCompoundCue, ragel.AllOf(ragel.InRole(ragel.CookieLaterFragment), ragel.AnyOf(
				ragel.HasClass(compound),
				ragel.AllOf(ragel.HasClass(redirect), ragel.HasClass(path)),
				ragel.AllOf(ragel.HasClass(open), ragel.HasClass(comma), ragel.HasClass(closeList)),
			))),
		}},
	}
}

var recordKeyParts = []string{"alg", "jku", "x5u", "kid", "oast"}

const (
	cookieObjectMarker byte = 1 << iota
	cookieObjectSpace
	cookieObjectKnown
)

// The identifier and Cookie compilers consume the same escaped dictionary.
var prototypeTerms, prototypePattern = func() ([]string, string) {
	terms := make([]string, len(prototypeLiterals))
	escaped := make([]string, len(terms))
	for i, p := range prototypeLiterals {
		terms[i], escaped[i] = p.Text, regexp.QuoteMeta(p.Text)
	}
	return terms, strings.Join(escaped, "|")
}()

// Both marker classes veto the same admission rule. The separate space
// output is the sole trigger for identifier-word evidence in that rule.
var cookieObjectForms = func() *ragel.ASCIIClassifier {
	parts := []string{prototypePattern}
	for _, part := range recordKeyParts {
		parts = append(parts, regexp.QuoteMeta(part))
	}
	return compileWireForms("(?si:.*(?:"+strings.Join(parts, "|")+").*)", "(?s:.* .*)")
}()

func cookieFieldSchema(screen bool) ragel.CookieSchema {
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
		spec.MaxFormBytes = spec.MaxValueBytes
	}
	schema := ragel.CookieSchema{Fields: spec}
	if screen {
		schema.Fragment = cookieFragmentSchema()
	} else {
		schema.ExtraForms = overflowCookieValue
		schema.MaxExtraBytes = 128
	}
	return schema
}

func compileCookieFields(screen bool) *ragel.CookieGrammar {
	schema := cookieFieldSchema(screen)
	var p *ragel.CookieGrammar
	var err error
	if screen {
		p, err = ragel.CompileCookieNamesWithFragmentDetail(schema, cookieNameBindings, ragel.CookieFragmentPlan{
			Forms: cookieFragmentForms, First: cookieSimple, Prefixes: cookiePrefixes,
			ContinueAfter: " \t\r\n\v\f'\"|>,",
		}, cookieFragmentDetail(), cookieDetailGuard)
		if err == nil {
			p, err = p.WithFragmentPrefixFilter(cookieLaunchPrefixes())
		}
		if err == nil {
			p, err = p.WithFragmentPrefixLimit(ragel.CookiePrefixLimit{On: cookieRedirect, Separator: '>', Trim: " \t\r\n\v\f", MaxBytes: 128})
		}
		if err == nil {
			p, err = p.WithComparedFragmentSuffixes(cookieLinkedOperands(), cookieSuffixes()...)
		}
		if err == nil {
			p, err = p.WithObjectForms(cookieObjectForms)
		}
		if err == nil {
			p, err = p.WithValueContains(uint64(formContainsKey), prototypeTerms...)
		}
		if err == nil {
			p, err = p.WithValueWindows(cookieWindows)
		}
	} else {
		p, err = ragel.CompileCookieSchema(schema)
	}
	if err != nil {
		panic(err)
	}
	return p
}

// Each word belongs to its original case policy. Windows cease on a
// dead prefix and never inspect positions past the actual value.
type cookieLeadFacts uint16

const (
	cookieHeadKnown cookieLeadFacts = 1 << iota
	cookieEnvelope
	cookieOpen
	cookiePercentOpen
	cookieTokenHead
	cookieSerialization
	cookieEscapeHead
	cookieNumberLead
	cookieHexOctet
	cookieQuartet
	cookieTransferPreview
	cookieHexDigit
	cookieFileClass
)

// transferExcluded is valid only on the exact, complete wire spelling.
// Assignment bodies may start at a different offset. A percent transfer
// has its own decoder and cannot be ruled out by the raw quartet.
func (f cookieLeadFacts) transferExcluded(n int, m *[4]uint64) bool {
	return f&cookieHeadKnown != 0 && m != nil && m[0]&(1<<'='|1<<'%') == 0 &&
		(n < 8 || n > 384 || ((n&1 != 0 || f&cookieHexOctet == 0) && (n > 344 || n%4 == 1 || f&cookieQuartet == 0)))
}

func (m *httpFieldMeta) commitCookieForms(flags uint64) {
	m.wireForm = formChecked | uint16(flags)
	m.cookieHead = cookieLeadFacts(flags >> 16)
}

const cookieSerialPattern = `(?i:eyj|ro0a|gasv|aced|ac[ :\-]ed)`
const cookieOtherPattern = `P[DHCGK]|BAh|UEs|TVq|Tzo|f0V|YTo|Czo|_wE`

const cookiePaddingPattern = paddedPart + `(?:~` + paddedPart + `)*`
const cookieSensorPattern = `[[:xdigit:]]{16,64}~` + paddedPart + `(?:[~|]` + paddedPart + `)*`
const cookieExcludedPattern = `[/PgGyYrR-]`
const cookieEscapePattern = `\+A|%2[Bb]`

var cookiePositionForm = compileWireForms(`u`)

var cookieWindows = func() *ragel.FieldWindows {
	head, err := compileWireForms(
		cookieSerialPattern, cookieOtherPattern, cookieExcludedPattern, `[{%]`,
		`(?s:.)`, `eyJ`, `[\{\[]`, `%[57][Bb]`, `[G_]`, cookieEscapePattern, `[0-9]`, `[2367]`,
	).WithOutputs(
		uint64(formTransferPrefix)|uint64(cookieSerialization)<<16, uint64(formTransferPrefix), uint64(formExcludedHead), uint64(formObjectHead),
		uint64(cookieHeadKnown)<<16, uint64(cookieEnvelope)<<16, uint64(cookieOpen)<<16, uint64(cookiePercentOpen)<<16,
		uint64(cookieTokenHead)<<16, uint64(cookieEscapeHead)<<16, uint64(cookieNumberLead)<<16, uint64(cookieHexDigit)<<16,
	)
	if err != nil {
		panic(err)
	}
	prefix, err := scalarTransfers.CompilePrefix(ragel.TransferPrefix{
		Hex: uint64(cookieHexOctet) << 16, Base64: uint64(cookieQuartet) << 16, Preview: uint64(cookieTransferPreview) << 16,
	}, 1024)
	if err != nil {
		panic(err)
	}
	head, err = ragel.JoinASCIIClassifiers(head, prefix, 1024)
	if err != nil {
		panic(err)
	}
	delayed := cookiePositionForm
	plan, err := ragel.CompileFieldWindows(
		ragel.FieldWindow{Start: 0, Width: 8, Classifier: head},
		ragel.FieldWindow{Start: 257, Width: 1, Classifier: delayed, Shift: 14},
	)
	if err != nil {
		panic(err)
	}
	return plan
}()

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
				pb.current.cookieFragment = true
				decision := fielddecision.DecideCookieFragment(fielddecision.CookieFragment{
					Start: item.Start, End: item.End, Equal: item.Equal, First: item.First,
					Terminal: item.Has(cookieTerminal), Simple: item.Has(cookieSimple),
					Delay: item.Has(cookieDelay), Joined: item.Has(cookieJoined),
					CompoundCue: item.Has(cookieCompoundCue),
				})
				pb.current.terminalCommand = decision == fielddecision.FragmentPresent
				if decision == fielddecision.FragmentNeedsCompound {
					span := item.FragmentSpan
					plan := fielddecision.ResolveCookieOperands(fielddecision.CookieOperands{
						Width: item.End - item.Start, Staged: item.Has(cookieStaged), Redirect: item.Has(cookieRedirect),
						Launch:  fielddecision.CookieLaunchPossible(item.Has(cookieLaunch), item.PrefixExcluded, item.Has(cookieDynamicHead)),
						Joined:  item.Has(cookieJoined) || item.Has(cookiePrefixedJoin),
						Wrapper: item.Has(cookieWrapper), Ping: item.Has(cookiePing), Transfer: item.Has(cookieTransfer),
					}, fielddecision.CookieOperandDetail{
						Named: item.Has(cookieJoinName), Balanced: item.Has(cookieJoinBalanced), Inert: item.Has(cookieJoinInert),
						LeftWithinLimit: item.PrefixWithinLimit,
						Host:            item.Has(cookieHostComplete), HostLetter: item.Has(cookieHostLetter), IPv4: item.Has(cookieHostIPv4),
						Reference: item.Has(cookieReferenceComplete),
						Direct:    item.Has(cookieMakeBody),
						Start:     span.Start, End: span.End,
						Simple: span.Forms&operandSimple != 0, Staged: span.Forms&operandStage != 0, Launch: span.Forms&operandLaunch != 0,
					})
					plan = fielddecision.ResolveCookieEquality(plan,
						item.Has(cookieLinkUnknown), item.Has(cookieLinkEqual), item.Has(cookieLinkDifferent))
					// Other productions and wrapper spans retain their original reducer.
					pb.current.terminalCommand = plan == fielddecision.OperandPresent
					if plan == fielddecision.CheckLaunch || plan == fielddecision.CheckWrapper {
						operand := pair
						if plan == fielddecision.CheckWrapper {
							operand = pair[span.Start:span.End]
						}
						pb.current.terminalCommand = completeLaunchBytes(operand)
					}
				}
				pb.addBytes(LocCookie, "_raw", reqSliceString(reqBase, reqStr, pair), pair)
				pb.current.cookieFragment = false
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
			pb.current.cookieName = cookieKeyFacts(&item)
		}
		if v := &item.Value; !item.NameMatch && v.Known && pb.views != nil {
			if len(value) >= 5 && int(pb.cookieProjections) < len(pb.views.cookieMask) {
				pb.views.cookieMask[pb.cookieProjections] = v.Mask
				pb.cookieProjections++
				pb.current.cookieProjection = pb.cookieProjections
			}
			// The alphabet slots are bounded. The flags are inline and keep
			// their own validity even on fields beyond the last slot.
			if screen && v.FormsKnown {
				pb.current.commitCookieForms(v.Forms)
				if pb.current.cookieProjection != 0 && item.ExtraKnown {
					pb.current.cookieObject = cookieObjectKnown | byte(item.ExtraForms)
				}
			}
		}
		pb.current.eventCandidate = item.AssignmentDepth == 1
		pb.current.boundEvent = item.AssignmentDepth == 2
		name := reqSliceString(reqBase, reqStr, k)
		// The identifier and the value share the complete, case-sensitive
		// wire name. Never project it onto a fragment or the following pair.
		if item.NameKnown {
			pb.current.nameBinding = bindingReady
			if item.NameClasses != 0 {
				pb.current.nameBinding = bindingClass(len(k), item.NameClasses)
			}
			pb.current.nameUses = keyUses(item.NameForms)
		}
		pb.addBytes(LocCookie, name, reqSliceString(reqBase, reqStr, value), embed)
		pb.current.cookieProjection = 0
		pb.current.cookieObject = 0
		pb.current.wireForm = 0
		pb.current.cookieHead = 0
		pb.current.eventCandidate = false
		pb.current.boundEvent = false
		pb.current.component = httpValueOnly
		if screen && !item.NameMatch && httpNameShape(item.NameShape).identifier(len(k)) {
			pb.current.cookieName = cookieKeyFacts(&item)
			pb.addIdentifier(LocCookie, name)
		}
		pb.current.cookieName = 0
		pb.current.nameBinding, pb.current.nameUses = 0, 0
	}
	return count, orphanHdrInject
}

const (
	formAnalytics        = fielddecision.CookieAnalytics
	formFBDot            = fielddecision.CookieFBDot
	formQuotedHex        = fielddecision.CookieQuotedHex
	formHexParts         = fielddecision.CookieHexParts
	formKeyHex           = fielddecision.CookieKeyHex
	formPadded           = fielddecision.CookiePadded
	formSensor           = fielddecision.CookieSensor
	formNumericMap       = fielddecision.CookieNumericMap
	formLabelDollar      = fielddecision.CookieLabelDollar
	formDelimited        = fielddecision.CookieDelimited
	formContainsKey      = fielddecision.CookieContainsKey
	formTransferPrefix   = fielddecision.CookieTransferPrefix
	formExcludedHead     = fielddecision.CookieExcludedHead
	formExcludedPosition = fielddecision.CookieExcludedPosition
	formObjectHead       = fielddecision.CookieObjectHead
)

// Zero, one or two terminal padding bytes per token. Separators are
// grammatical boundaries, including the empty token at either end.
const paddedPart = `[a-zA-Z0-9+/_-]*={0,2}`

// Field punctuation can be percent spelled independently. An empty nested
// value must use the same spelling for both delimiters. Keys and digits
// stay on the original track. The map grammar does not consume whitespace.
const (
	mapQuote        = `(?:"|%22)`
	mapIntegerEntry = mapQuote + `[A-Za-z0-9_-]{1,64}` + mapQuote + `(?::|%3[Aa])(?:[0-9]{1,16}|\{\}|\[\]|%7[Bb]%7[Dd]|%5[Bb]%5[Dd])`
	numericMap      = `(?:\{|%7[Bb])` + mapIntegerEntry + `(?:(?:,|%2[Cc])` + mapIntegerEntry + `)*(?:\}|%7[Dd])`
)

// The slash is permitted only when escaped. Each item owns its
// punctuation and word boundaries in the decoded view.
var cookieParts = func() *ragel.SegmentPlan {
	p, err := ragel.CompileSegmentPlan(ragel.SegmentSpec{
		Alphabet:   "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_-./",
		Separators: "|", Escaped: "|/", EscapedOnly: "/",
		NotFirst: "./", NotLast: ".", NoRepeat: "./",
		MinItems: 2, MaxItems: 17, MaxWidth: 64, Literals: prototypeOnly,
	})
	if err != nil {
		panic(err)
	}
	return p
}()

// Compile a necessary wire shape from the same declaration as the
// decoded list. It can veto activation but never certify a value.
var cookieListWire = func() string {
	pat, ok := cookieParts.WirePattern()
	if !ok {
		panic("secvec: cookie list requires an ASCII wire grammar")
	}
	return pat
}()

var cookieSpellingForms = compileBoundedWireForms(544,
	`G[AS][12]\.[0-9]+(?:\.[0-9]+)*`,
	`fb\.[0-9]{2,}(?:\.[0-9]+)*`,
	`"[a-zA-Z0-9_-]{1,24}=[[:xdigit:]-]+"`,
	`[[:xdigit:]-]{1,40}(?:\|[[:xdigit:]-]{1,40})+`,
	`[a-zA-Z0-9+/_-]{16,}(?i:\?key=|%3fkey%3d)[[:xdigit:]]{16,64}`,
	cookiePaddingPattern,
	cookieSensorPattern,
	numericMap,
	`[a-zA-Z0-9_-](?:[a-zA-Z0-9_-]|\$[a-z0-9])*`,
	cookieListWire,
)

// The terminal label is part of the spelling, not a prefix. Its
// accepting state is read at the committed value cut, before the next
// separator. Other alphabets retain independent path semantics.
var cookieForms = func() *ragel.ASCIIClassifier {
	suffix, err := compileWireForms("[A-Za-z0-9_.-]*\\.(?:" + execExtensions + "|" + tailExtensions + ")").WithOutputs(uint64(cookieFileClass) << 16)
	if err != nil {
		panic(err)
	}
	plan, err := ragel.JoinASCIIClassifiers(cookieSpellingForms, suffix, 1024)
	if err != nil {
		panic(err)
	}
	return plan
}()

// wireForm is local to one field in one message. A header and a cookie
// cannot share a field. Never use this memo for a transformed track.
const formChecked = fielddecision.CookieComplete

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

func (stats *HTTPScanStats) consumeSetCookie(f ragel.SetCookieFacts) {
	stats.SetCookieFields++
	stats.SetCookieAttributes += f.Attributes
	stats.SetCookieAnomalies += f.Malformed
	stats.SetCookieDuplicateAttributes += f.Duplicates
}

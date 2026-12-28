package secvec

import (
	"math/bits"

	"github.com/yaklang/minirehs"
	"github.com/yaklang/minirehs/ragel"
)

const (
	docObsMentionPlain int32 = 1 << iota
	docObsMentionJSON
	docObsClickMatched
	docObsReportKey1
	docObsReportKey2
	docObsReportKey3
	docObsReportKey4
	docObsReportKey5
	docObsJSONEscLF
	docObsStartsFence
	docObsInlineCmd
	docObsInlineSubshell
	docObsInlineDeser
	docObsInlineSQLStack
	docObsInlineSSRF
	docObsTripleSlashRaw
	docObsTripleSlashURL
	docObsNormMacroURL
	docObsORMMyBatisRaw
	docObsORMMyBatisJSON
	docObsDecFenceInlineCmd
	docObsDecFenceInlineSubshell
	docObsDecFenceInlineDeser
	docObsDecFenceInlineSQLStack
	docObsDecFenceInlineSSRF
	docObsHTMLExamplePfx
	docObsORMJSONBacktick
	docObsORMJSONBslashDotDot
	docObsORMJSONSemiDash
	docObsORMJSONNoInsert
	docObsORMRawAllowRec
	docObsDocCandidate = -1 << 31
)

const docObsReportKeyShift = 3

type docContextModule struct {
	spec *embedRulesSpec
}

func newDocContextModule(spec *embedRulesSpec) ragel.Module {
	return &docContextModule{spec: spec}
}

func (m *docContextModule) Name() string { return "doc_context" }

const (
	mpBitScriptTag uint8 = iota
	mpBitXSSSink
	mpBitJNDI
	mpBitColonSlashSlash
	mpBitPHPOpen
	mpBitUnion
	mpBitSelect
	mpBitDoubleDash
	mpBitSQLTautOrSleep
	mpBitUnixCmd
	mpBitDoubleBrace
	mpBitHTMLChildSink
	mpBitHTMLOpenTagSink
)

const (
	docCellPHPSubClass       ragel.Class = 1 << 11
	docCellShellDelims5Class ragel.Class = 1 << 12
	docCellSSTIExprClass     ragel.Class = 1 << 13
)

const (
	relWinBitSens = 0
	relWinBitExt  = 1
	relWinBit3Dot = 2
)

var (
	docSpanAC          *miniMaskAC
	docCellTextPlan    *ragel.TextPlan
	docXMLScriptSinkAC *miniMaskAC
	docFuzztagAC       *miniMaskAC
	docRelWinAC        *miniMaskAC
)

func init() {
	var spanPats []miniMaskACPat
	addSpan := func(bit uint8, lits ...string) {
		for _, s := range lits {
			spanPats = append(spanPats, miniMaskACPat{int(bit), s})
		}
	}
	addSpan(mpBitScriptTag, "<script", "<svg", "<img", "<iframe")
	addSpan(mpBitXSSSink, "alert(", "onerror=", "onload=", "javascript:", "fetch(")
	addSpan(mpBitJNDI, "${jndi:")
	addSpan(mpBitColonSlashSlash, "://")
	addSpan(mpBitPHPOpen, "<?php")
	addSpan(mpBitUnion, "union")
	addSpan(mpBitSelect, "select")
	addSpan(mpBitDoubleDash, "--")
	addSpan(mpBitSQLTautOrSleep, "or 1=1", "or '1'='1", "sleep(", "select ")
	addSpan(mpBitUnixCmd, "/bin/sh", "/bin/bash", "/etc/passwd", "cat ", "whoami")
	addSpan(mpBitDoubleBrace, "{{")
	addSpan(mpBitHTMLChildSink, "<script", "javascript:", "vbscript:", "srcdoc=", "alert(", "confirm(", "prompt(")
	addSpan(mpBitHTMLOpenTagSink, "javascript:", "srcdoc=", "data:text/html")
	docSpanAC = newMiniMaskAC(spanPats)

	docCellTextPlan = func() *ragel.TextPlan {
		type cellEntry struct {
			text  string
			fold  bool
			class ragel.Class
		}
		var list []cellEntry
		idx := make(map[string]int)
		add := func(lit string, fold bool, cls ragel.Class) {
			if i, ok := idx[lit]; ok {
				list[i].class |= cls
				return
			}
			idx[lit] = len(list)
			list = append(list, cellEntry{text: lit, fold: fold, class: cls})
		}
		for _, p := range spanPats {
			if p.bit <= int(mpBitDoubleBrace) {
				add(p.lit, true, ragel.Class(1)<<uint(p.bit))
			}
		}
		for _, s := range []string{"$", "("} {
			add(s, false, docCellPHPSubClass)
		}
		for _, s := range []string{";", "|", "&", "`", "$"} {
			add(s, false, docCellShellDelims5Class)
		}
		for _, s := range []string{"*", "_"} {
			add(s, false, docCellSSTIExprClass)
		}
		words := make([]ragel.Word, len(list))
		for i, e := range list {
			words[i] = ragel.Word{
				ID:        ragel.WordID(i + 1),
				Text:      e.text,
				Match:     ragel.WordContains,
				Class:     e.class,
				FoldASCII: e.fold,
			}
		}
		p, err := ragel.CompileTextPlan(ragel.TextSpec{Words: words})
		if err != nil {
			panic(err)
		}
		return p
	}()

	docXMLScriptSinkAC = newMiniMaskAC([]miniMaskACPat{
		{0, "alert("},
		{0, "javascript:"},
		{0, "confirm("},
	})

	var fuzzPats []miniMaskACPat
	for _, s := range []string{
		"__", "(\"", "('",
		"config", "self", "request", "lipsum", "cycler", "joiner", "namespace",
		"popen", "runtime", "processbuilder", "constructor", "|attr", "freemarker",
		"exec(", "system(", "java.", "os.", "settings", "application",
		"hex_decode", "base64_decode", "passthru", "shell_exec",
	} {
		fuzzPats = append(fuzzPats, miniMaskACPat{0, s})
	}
	docFuzztagAC = newMiniMaskAC(fuzzPats)

	var relPats []miniMaskACPat
	for _, s := range []string{
		"etc/", "proc/", "var/", "root/", "win.ini", "boot.ini", "system32",
		"web.xml", "web.config", "wp-config", "web-inf", "meta-inf",
		"id_rsa", "authorized_keys", ".env", ".git/",
		"application.properties", "application.yml",
		"passwd", "shadow", "hosts", "cmdline", "environ",
		"%00", "%2e", "..;",
	} {
		relPats = append(relPats, miniMaskACPat{relWinBitSens, s})
	}
	for _, s := range []string{
		".md", ".png", ".jpg", ".svg", ".webp", ".gif", ".go", ".yak",
		".js", ".ts", ".py", ".java", ".json", ".yaml", ".yml",
	} {
		relPats = append(relPats, miniMaskACPat{relWinBitExt, s})
	}
	relPats = append(relPats, miniMaskACPat{relWinBit3Dot, "../../.."})
	docRelWinAC = newMiniMaskAC(relPats)
}

func evalDocSpanMask(sub []byte) uint16 {
	var st uint16
	var mask uint64
	for i := 0; i < len(sub); i++ {
		var o0 uint64
		st, o0, _ = docSpanAC.step(st, sub[i])
		mask |= o0
	}
	return uint16(mask)
}

type relSensWin struct {
	start int
	end   int
}

type docContextTrackState struct {
	inline    inlineProse
	citations documentCitations
	click     clickSpans
	directive directiveSpan
	mention   directiveMention
	spec      *embedRulesSpec

	// XML <ns:script ...> bounded windows
	xmlScriptWins   [4]relSensWin
	xmlScriptWinCnt int

	// {{ ... }} brace & fuzztag tracking (lazily scanned from firstBraceOff at OnEOF)
	hasDoubleBrace bool
	hasSelectGroup bool
	firstBraceOff  int

	// ../ relative path chain tracking & bounded ahead windows
	lastDotDotEnd    int
	dotDotChainStart int
	relSensWins      [8]relSensWin
	relSensWinCnt    int
	relCJKWins       [8]relSensWin
	relCJKWinCnt     int
}

func (d *docContextTrackState) Reset() {
	d.inline = inlineProse{}
	d.citations = documentCitations{}
	d.click = clickSpans{}
	d.directive = directiveSpan{}
	d.mention = directiveMention{}
	d.xmlScriptWinCnt = 0
	d.hasDoubleBrace = false
	d.hasSelectGroup = false
	d.firstBraceOff = 0
	d.lastDotDotEnd = -1
	d.dotDotChainStart = 0
	d.relSensWinCnt = 0
	d.relCJKWinCnt = 0
}

func (d *docContextTrackState) Step(_ *ragel.ActionCtx, _ byte) bool {
	return false
}

func (d *docContextTrackState) EOFOnly() bool { return true }

func (d *docContextTrackState) OnEOF(ctx *ragel.ActionCtx) {
	if ctx.Track() == ragel.TrackRaw && ctx.Stats().Freq['>'] != 0 {
		lo1, hi1, ok1 := ctx.UnfencedSpan(d.spec.ids.xssDangerTagSink)
		lo2, hi2, ok2 := ctx.UnfencedSpan(d.spec.ids.xssBreakoutTag)
		if ok1 || ok2 {
			seg := ctx.TrackBytes()
			if ok1 && hasBenignClosedTagSpan(seg, lo1, hi1) {
				ctx.SetFlag(d.spec.flags.docBenignClosedTag)
			}
			if ok2 && hasBenignHTMLContainerSpan(seg, lo2, hi2) {
				ctx.SetFlag(d.spec.flags.docBenignHTMLContainer)
			}
		}
	}
	if d.hasSelectGroup && scalarSubquery(ctx.TrackBytes()) {
		ctx.SetFlag(d.spec.flags.scalarSubquery)
	}
	d.numericText(ctx)
	d.templateScalar(ctx)
	d.commandAssembly(ctx)
	d.markupRegion(ctx)
	if headerTransitionCandidate(ctx) && headerTransition(ctx.TrackBytes()) {
		ctx.SetFlag(d.spec.flags.headerTransition)
	}
	d.sqlFragment(ctx)
	if numericViewCandidate(ctx) && (matchNumericEncoding(ctx.TrackBytes()) ||
		ctx.Track() == ragel.TrackDecoded && ctx.Stats().HexUniEsc != 0 && escapedComparison.Match(ctx.TrackBytes())) {
		ctx.SetFlag(d.spec.flags.numericPredicate)
		ctx.SetFlag(d.spec.flags.encodedPredicate)
	}
	if ctx.Track() == ragel.TrackRaw && d.click.page != 0 && ctx.HasFlag(d.spec.flags.captionRecord) {
		buf := ctx.TrackBytes()
		a, z, i := int(d.click.page), int(d.click.link), int(d.click.pid)
		end := i + z - a
		if a > 0 && a < z && z < i && end <= len(buf) && z-a <= 256 &&
			string(buf[a:z]) == string(buf[i:end]) && httpHasPrefixFold(buf[end:], "%2526") {
			ctx.SetReg(d.spec.regs.docObsFacts, ctx.Reg(d.spec.regs.docObsFacts)|docObsClickMatched)
		}
	}
	if d.xmlScriptWinCnt == 0 && !d.hasDoubleBrace && d.relSensWinCnt == 0 && d.relCJKWinCnt == 0 {
		return
	}
	f := &d.spec.flags
	buf := ctx.TrackBytes()
	n := len(buf)

	for i := 0; i < d.xmlScriptWinCnt; i++ {
		w := d.xmlScriptWins[i]
		lo, hi := w.start, w.end
		if lo < 0 {
			lo = 0
		}
		if hi > n {
			hi = n
		}
		var st uint16
		hit := false
		for k := lo; k < hi; k++ {
			var o0 uint64
			st, o0, _ = docXMLScriptSinkAC.step(st, buf[k])
			if o0 != 0 {
				ctx.SetFlag(f.xmlNsScriptSink)
				hit = true
				break
			}
		}
		if hit {
			break
		}
	}

	if d.hasDoubleBrace && d.firstBraceOff < n {
		inBrace := false
		var st uint16
		sub := buf[d.firstBraceOff:]
		for k := 0; k < len(sub); k++ {
			b := sub[k]
			if k > 0 {
				if sub[k-1] == '{' && b == '{' {
					inBrace = true
				} else if sub[k-1] == '}' && b == '}' {
					inBrace = false
				}
			}
			var o0 uint64
			st, o0, _ = docFuzztagAC.step(st, b)
			if o0 != 0 && inBrace {
				ctx.SetFlag(f.fuzztagBadInside)
			}
		}
		if inBrace {
			ctx.SetFlag(f.unclosedDoubleBrace)
		}
	}

	invalidAt := n + 1
	if !ctx.HasFlag(f.relPathInvalid) {
		for i := 0; i < d.relSensWinCnt; i++ {
			w := d.relSensWins[i]
			lo, hi := w.start, w.end
			if lo < 0 {
				lo = 0
			}
			if hi > n {
				hi = n
			}
			var st uint16
			for k := lo; k < hi; k++ {
				var o0 uint64
				st, o0, _ = docRelWinAC.step(st, buf[k])
				if (o0 & (1 << relWinBitSens)) != 0 {
					ctx.SetFlag(f.relPathInvalid)
					if k+1 < invalidAt {
						invalidAt = k + 1
					}
					break
				}
			}
		}
	}

	for i := 0; i < d.relCJKWinCnt; i++ {
		w := d.relCJKWins[i]
		if w.start >= invalidAt {
			continue
		}
		lo, hi := w.start, w.end
		if lo < 0 {
			lo = 0
		}
		if hi > n {
			hi = n
		}
		var st uint16
		var mask uint64
		for k := lo; k < hi; k++ {
			var o0 uint64
			st, o0, _ = docRelWinAC.step(st, buf[k])
			mask |= o0
		}
		if (mask & (1 << relWinBitExt)) == 0 {
			if (mask & (1 << relWinBit3Dot)) != 0 {
				ctx.SetFlag(f.relPathInvalid)
			} else {
				ctx.SetFlag(f.relNeedsCJK24)
			}
		}
	}
}

func (m *docContextModule) Register(b *ragel.Builder) {
	m.contextPrefixes(b)
	m.reportQueries(b)
	m.scalarLaunches(b)
	m.graphQueries(b)
	m.displayExpressions(b)
	m.scalarArrays(b)
	m.computedOutput(b)
	m.quotedComparison(b)
	m.numericSQL(b)
	m.scalarSubqueries(b)
	m.pathProjection(b)
	m.pathPredicate(b)
	m.pathOperation(b)
	m.scalarPredicates(b)
	m.scalarListings(b)
	m.activeMarkup(b)
	m.scriptElement(b)
	m.binaryBindings(b)
	m.staticContent(b)
	m.indexedReferences(b)
	m.catalogText(b)
	m.entityRecords(b)
	m.linkRecords(b)
	m.spec.flags.versionTag = b.Flag("script_version")
	b.RuleFlag(m.spec.flags.versionTag, reAtom(b, `javascript:[0-9]{1,6}(?:\.[0-9]{1,6}){2,3}$`))
	f := &m.spec.flags
	subs := &m.spec.subs

	f.mdSOIPipeOrH1 = b.Flag("md_soi_pipe_or_h1")
	f.startsMarkupEsc = b.Flag("starts_markup_esc")
	f.crlfSynthHeader = b.Flag("crlf_synth_header")
	f.headerTransition = b.Flag("scalar_header_transition")
	f.numericSleepCall = b.Flag("numeric_sleep_call")
	f.trailingBareShellSuf = b.Flag("trailing_bare_shell_suf")
	f.trailingNewlineShellSuf = b.Flag("trailing_nl_shell_suf")
	f.trailingEscShellSuf = b.Flag("trailing_esc_shell_suf")
	f.trailingAmpID = b.Flag("trailing_amp_id")
	f.exactBareIDCmd = b.Flag("exact_bare_id_cmd")
	f.trailingBareShellCmd = b.Flag("trailing_bare_shell_cmd")
	f.docBenignClosedTag = b.Flag("doc_benign_closed_tag")
	f.docBenignHTMLContainer = b.Flag("doc_benign_html_container")

	b.ExcludeEnclosureSchemes("javascript:", "vbscript:", "data:")
	b.ObserveEnclosureCells(docCellTextPlan)

	subs.docCtx = b.RegisterTrackState("doc_context_state", true, func() ragel.TrackState {
		return &docContextTrackState{spec: m.spec}
	})
	m.spec.regs.directiveStart = b.ObservationReg("directive_start")
	m.spec.regs.directiveEnd = b.ObservationReg("directive_end")
	m.spec.regs.docObsFacts = b.ObservationReg("doc_obs_facts")
	m.inlineReferences(b)
	m.documentCitations(b)
	m.annotatedLiterals(b)
	m.directives(b)
	subs.shortShellTail = b.RegisterTrackState("short_shell_tail", true, func() ragel.TrackState {
		return &shortShellTailTrackState{spec: m.spec}
	})

	// 1. Declarative prefix/suffix/next-set rules
	b.PrefixFlag(ragel.PrefixSOI, false, f.mdSOIPipeOrH1, "|", "# ")
	b.PrefixFlag(ragel.PrefixTrimSOI, true, f.startsMarkupEsc,
		"<", "\"><", "'><", "javascript:", "{%", "{{", "${jndi:",
	)
	sleepNextArgMask := ragel.BuildByteSetMask("0123456789 /")
	b.RuleFlag(f.numericSleepCall, b.GuardNextInSet(
		sleepNextArgMask,
		ciLitGroup(b, "sleep(", "pg_sleep(", "benchmark("),
	))

	b.TrimSuffixFlag(true, f.trailingBareShellSuf,
		";id", "|id", "; id", "| id",
		"&&id", "||id", "&& id", "|| id", "& id",
		";ls", "|ls", "; ls", "| ls",
		";pwd", "|pwd", "; pwd", "| pwd",
		";rev", "|rev", "; rev", "| rev",
		";env", "|env", "; env", "| env",
		";whoami", "|whoami", ";uname", "|uname",
	)
	b.TrimSuffixFlag(true, f.trailingNewlineShellSuf,
		"\nid", "\n id", "\nwhoami", "\n whoami", "\nuname", "\n uname",
	)
	b.TrimSuffixFlag(true, f.trailingEscShellSuf,
		"\\nid", "\\nid|", "\\nid;", "|nid", "\\nwhoami",
	)
	b.TrimSuffixFlag(true, f.trailingAmpID, "&id")
	b.ExactTrimFlag(true, f.exactBareIDCmd, "id|", "id;", "\\nid")

	// 2. Detect header names immediately after a decoded line break in pure C99.
	fixedHeader := b.DefineParallelDFA("crlf_fixed_hdr_dfa", false, func(d *ragel.ParallelDFABuilder) {
		d.OnByte(d.Start(), ':', ragel.DeadDFAState, ragel.EffectSetFlag(f.crlfSynthHeader))
	})
	if line, ok := any(b).(interface {
		LinePrefixAfterBreakEnterDFA(ragel.TrackMask, bool, ragel.DFAID, ...string)
	}); ok {
		line.LinePrefixAfterBreakEnterDFA(ragel.TrackMaskDecoded, true, fixedHeader, "location", "refresh", "server", "status")
	} else {
		b.OnLinePrefixAfterBreakTrack(ragel.TrackMaskDecoded, true, func(ctx *ragel.ActionCtx) {
			ctx.SetFlag(f.crlfSynthHeader)
		}, "location:", "refresh:", "server:", "status:")
	}

	// The prefix trie consumed the first ASCII letter. Count that byte
	// toward the 4..29 byte limit. A line break always retires this
	// recognizer before a new prefix can enter it.
	header := b.DefineParallelDFA("crlf_dash_hdr_dfa", false, func(d *ragel.ParallelDFABuilder) {
		var plain, dashed [30]ragel.DFAState
		plain[1] = d.Start()
		for i := 2; i < len(plain); i++ {
			plain[i] = d.NewState("name")
			dashed[i] = d.NewState("dash")
		}
		step := func(from, to, dash ragel.DFAState) {
			d.OnRange(from, 'A', 'Z', to)
			d.OnRange(from, 'a', 'z', to)
			d.OnRange(from, '0', '9', to)
			d.OnByte(from, '-', dash)
		}
		for i := 1; i+1 < len(plain); i++ {
			step(plain[i], plain[i+1], dashed[i+1])
			if i > 1 {
				step(dashed[i], dashed[i+1], dashed[i+1])
			}
		}
		for i := 4; i < len(dashed); i++ {
			d.OnByte(dashed[i], ':', ragel.DeadDFAState, ragel.EffectSetFlag(f.crlfSynthHeader))
		}
	})
	letters := []string{
		"a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m",
		"n", "o", "p", "q", "r", "s", "t", "u", "v", "w", "x", "y", "z",
	}
	if line, ok := any(b).(interface {
		LinePrefixAfterBreakEnterDFA(ragel.TrackMask, bool, ragel.DFAID, ...string)
	}); ok {
		line.LinePrefixAfterBreakEnterDFA(ragel.TrackMaskDecoded, true, header, letters...)
	} else {
		b.OnLinePrefixAfterBreakTrack(ragel.TrackMaskDecoded, true, func(ctx *ragel.ActionCtx) { ctx.EnterDFA(header) }, letters...)
	}

	// 3. XML <ns:script ...> bounded window (evaluated lazily at OnEOF via docXMLScriptSinkAC)
	b.OnMatch(b.GuardFlagClear(f.xmlNsScriptSink, b.GuardPrevInSet(cbXMLNsMask, b.LitI(":script"))), func(ctx *ragel.ActionCtx) {
		if ctx.HasFlag(f.xmlNsScriptSink) {
			return
		}
		lb := ctx.Lookbehind(19)
		k := len(lb) - 1
		for k >= 0 {
			c := lb[k]
			if c == '<' {
				if k+1 < len(lb) && isASCIIAlphaByte(lb[k+1]) {
					tagStart := ctx.MatchStart() - (len(lb) - k)
					la := ctx.Lookahead(20)
					j := 0
					for j < len(la) && ctx.MatchEnd()+j < tagStart+20 {
						ch := la[j]
						if isASCIIAlphaByte(ch) || (ch >= '0' && ch <= '9') || ch == '-' || ch == ':' {
							j++
						} else {
							break
						}
					}
					wStart := ctx.MatchEnd() + j
					wEnd := wStart + 140
					dc := ctx.TrackState(subs.docCtx).(*docContextTrackState)
					if dc.xmlScriptWinCnt < len(dc.xmlScriptWins) {
						dc.xmlScriptWins[dc.xmlScriptWinCnt] = relSensWin{start: wStart, end: wEnd}
						dc.xmlScriptWinCnt++
					} else {
						dc.xmlScriptWins[len(dc.xmlScriptWins)-1] = relSensWin{start: wStart, end: wEnd}
					}
				}
				return
			}
			if !(isASCIIAlphaByte(c) || (c >= '0' && c <= '9') || c == '-' || c == ':') {
				return
			}
			k--
		}
	})

	// 4. Causal {{ ... }} & fuzztag checks. Pure C99 sets doubleBraceOpen and
	// nonPropDoubleBrace on every match; only the first "{{" per track yields.
	firstBraceSeen := b.Flag("doc_first_brace_seen")
	b.RuleFlag(f.doubleBraceOpen, b.Lit("{{"))
	b.RuleFlag(f.nonPropDoubleBrace, b.GuardPrevNot('=', b.GuardPrevNot('$', b.Lit("{{"))))
	b.OnMatch(b.GuardFlagClear(firstBraceSeen, b.Lit("{{")), func(ctx *ragel.ActionCtx) {
		ctx.SetFlag(firstBraceSeen)
		if ctx.Track() == ragel.TrackRaw && !ctx.InCodeFence() {
			sub := ctx.TrackBytes()[ctx.MatchStart():]
			inBrace := false
			var st uint16
			for k := 0; k < len(sub); k++ {
				ch := sub[k]
				if k > 0 {
					if sub[k-1] == '{' && ch == '{' {
						inBrace = true
					} else if sub[k-1] == '}' && ch == '}' {
						inBrace = false
					}
				}
				var o0 uint64
				st, o0, _ = docFuzztagAC.step(st, ch)
				if o0 != 0 && inBrace {
					ctx.SetFlag(f.fuzztagBadInside)
				}
			}
			if inBrace {
				ctx.SetFlag(f.unclosedDoubleBrace)
			}
			return
		}
		dc := ctx.TrackState(subs.docCtx).(*docContextTrackState)
		if !dc.hasDoubleBrace {
			dc.hasDoubleBrace = true
			dc.firstBraceOff = ctx.MatchStart()
		}
	})

	// 5. Causal ../ benign relative path vs sensitive target / CJK24 windows (evaluated at OnEOF via docRelWinAC)
	// Record every occurrence, including an unfenced occurrence after a
	// fenced one. Pure C99 marks SOI and disallowed preceding bytes invalid
	// without yielding; only candidate relative-path windows yield to Go.
	b.RuleFlag(f.hasDotDotSlash, b.Lit("../"))
	b.RuleFlag(f.relPathInvalid, b.GuardPrevBoundary(cbRelInvalidPrevMask, b.Lit("../")))
	b.OnMatch(b.GuardFlagClear(f.relPathInvalid, b.GuardPrevInSet(cbRelValidOrChainPrevMask, b.Lit("../"))), func(ctx *ragel.ActionCtx) {
		dc := ctx.TrackState(subs.docCtx).(*docContextTrackState)
		mf, mt := ctx.MatchStart(), ctx.MatchEnd()
		lead := mf
		if dc.lastDotDotEnd == mf {
			lead = dc.dotDotChainStart
		} else {
			dc.dotDotChainStart = mf
		}
		dc.lastDotDotEnd = mt

		if lead == 0 {
			ctx.SetFlag(f.relPathInvalid)
			return
		}
		if dc.relSensWinCnt < len(dc.relSensWins) {
			dc.relSensWins[dc.relSensWinCnt] = relSensWin{start: mf, end: mf + 56}
			dc.relSensWinCnt++
		} else {
			dc.relSensWins[len(dc.relSensWins)-1] = relSensWin{start: mf, end: mf + 56}
		}

		// Bounded O(1) 2-byte lookbehind relative to lead
		buf := ctx.TrackBytes()
		prev := buf[lead-1]
		easyOK := prev == '(' || prev == '`' || prev == '"' || prev == '\'' ||
			(prev == '.' && (lead < 2 || buf[lead-2] != '.')) ||
			(prev == '/' && lead >= 2 && (buf[lead-2] == '"' || buf[lead-2] == '\'' || buf[lead-2] == '.' || isWordByte(buf[lead-2]))) ||
			(prev == ' ' && lead >= 2 && buf[lead-2] == '-')
		if easyOK {
			return
		}
		if prev == ' ' || prev == ':' || prev >= 0x80 {
			if dc.relCJKWinCnt < len(dc.relCJKWins) {
				dc.relCJKWins[dc.relCJKWinCnt] = relSensWin{start: mf, end: mf + 56}
				dc.relCJKWinCnt++
			}
			return
		}
		ctx.SetFlag(f.relPathInvalid)
	})

	// Keep the first match, even inside a fence. Require a value and reject
	// equality before checking the open tag. Older scanners use the same
	// 125-byte lookbehind and 120-byte attribute limit in the callback.
	trigger := b.Re(`[\x00-\x20/'"]on[a-z]{3,18}[ \t]*=`, minirehs.FlagCaseless)
	if guarded, ok := any(b).(interface {
		GuardTagAttribute(uint16, uint8, uint16, ragel.Expr) ragel.Expr
	}); ok {
		tag := guarded.GuardTagAttribute(125, 19, 120, trigger)
		value := b.GuardMinRemaining(1, b.GuardNextNot('=', tag))
		b.RuleFlag(f.inlineTagOnEvent, b.GuardFlagClear(f.inlineTagOnEvent, value))
		return
	}
	b.OnMatch(trigger, func(ctx *ragel.ActionCtx) {
		if ctx.HasFlag(f.inlineTagOnEvent) {
			return
		}
		la := ctx.Lookahead(1)
		if len(la) == 0 || la[0] == '=' {
			return
		}
		mf, mt := ctx.MatchStart(), ctx.MatchEnd()
		lb := ctx.Lookbehind(125)
		lbLen := len(lb)
		for idx := lbLen - 1; idx >= 0; idx-- {
			b0 := lb[idx]
			if b0 == '>' {
				return
			}
			if b0 == '<' {
				k := mf - (lbLen - idx)
				if idx+1 < lbLen && isASCIIAlphaByte(lb[idx+1]) {
					jOff := idx + 2
					for jOff < lbLen && jOff < idx+20 {
						c := lb[jOff]
						if isASCIIAlphaByte(c) || (c >= '0' && c <= '9') || c == '-' || c == ':' {
							jOff++
						} else {
							break
						}
					}
					j := mf - (lbLen - jOff)
					if j <= mf && mf-j < 120 && mt <= j+120 {
						var sep byte
						if jOff < lbLen {
							sep = lb[jOff]
						} else if mb := ctx.MatchedBytes(); len(mb) > 0 {
							sep = mb[0]
						}
						if sep <= ' ' || sep == '/' || sep == '"' || sep == '\'' {
							ctx.SetFlag(f.inlineTagOnEvent)
							return
						}
					}
				}
				_ = k
			}
		}
	})
}

// ==================== Early-Parking Short Escaped-Newline Trailing Shell Cmd Tracker ====================

type shortShellTailTrackState struct {
	spec     *embedRulesSpec
	dead     bool
	leadDone bool
	n        int
	buf      [68]byte
	pendWS   [16]byte
	pendCnt  int
}

func (s *shortShellTailTrackState) Reset() {}

func (s *shortShellTailTrackState) Step(_ *ragel.ActionCtx, _ byte) bool {
	return false
}

func (s *shortShellTailTrackState) EOFOnly() bool { return true }

func (s *shortShellTailTrackState) OnEOF(ctx *ragel.ActionCtx) {
	tb := ctx.TrackBytes()
	end := len(tb)
	for end > 0 && trimWSLUT[tb[end-1]] {
		end--
	}
	if end < 5 {
		return
	}
	// Fast reject 99.99% of inputs in 2 byte reads: must end with literal \n or \r (case-insensitive)
	last := asciiLowerLUT[tb[end-1]]
	if (last != 'n' && last != 'r') || tb[end-2] != '\\' {
		return
	}
	start := 0
	for start < end && trimWSLUT[tb[start]] {
		start++
	}
	tLen := end - start
	if tLen < 5 || tLen > 64 {
		return
	}
	var lowBuf [64]byte
	for k := 0; k < tLen; k++ {
		lowBuf[k] = asciiLowerLUT[tb[start+k]]
	}
	t := lowBuf[:tLen]
	for len(t) >= 2 && t[len(t)-2] == '\\' && (t[len(t)-1] == 'n' || t[len(t)-1] == 'r') {
		t = t[:len(t)-2]
	}
	if len(t) < 3 {
		return
	}
	f := &s.spec.flags
	if len(t) <= 36 && (sliceEqualASCII(t, "\\nid") || sliceHasSuffixASCII(t, "\\nid|") ||
		sliceHasSuffixASCII(t, "\\nid;") || sliceHasSuffixASCII(t, "|nid") ||
		sliceHasSuffixASCII(t, "\\nwhoami")) {
		ctx.SetFlag(f.trailingBareShellCmd)
		return
	}
	for _, suf := range []string{
		";id", "|id", "; id", "| id",
		"&&id", "||id", "&& id", "|| id", "& id",
		";ls", "|ls", "; ls", "| ls",
		";pwd", "|pwd", "; pwd", "| pwd",
		";rev", "|rev", "; rev", "| rev",
		";env", "|env", "; env", "| env",
		";whoami", "|whoami", ";uname", "|uname",
	} {
		if sliceHasSuffixASCII(t, suf) {
			ctx.SetFlag(f.trailingBareShellCmd)
			return
		}
	}
	if len(t) <= 8 && (sliceEqualASCII(t, "id|") || sliceEqualASCII(t, "id;")) {
		ctx.SetFlag(f.trailingBareShellCmd)
		return
	}
	if sliceHasSuffixASCII(t, "&id") && findByte(t, '=') < 0 && findByte(t, '?') < 0 {
		ctx.SetFlag(f.trailingBareShellCmd)
	}
}

func hasBenignClosedTagSpan(seg []byte, relFrom, relTo int32) bool {
	s, e := int(relFrom), int(relTo)
	if s < 0 || e > len(seg) || e-s < 12 || seg[s] != '<' {
		return false
	}
	span := seg[s:e]
	if sliceHasPrefixASCII(span, "<script") || sliceHasPrefixASCII(span, "<svg") || sliceHasPrefixASCII(span, "<math") {
		return false
	}
	gt := findByte(span, '>')
	if gt <= 0 || gt >= len(span)-4 {
		return false
	}
	openTag := span[:gt+1]
	if findByte(openTag, '=') >= 0 {
		for i := 1; i+4 < len(openTag); i++ {
			if (openTag[i-1] <= ' ' || openTag[i-1] == '/' || openTag[i-1] == '"' || openTag[i-1] == '\'') &&
				asciiLowerLUT[openTag[i]] == 'o' && asciiLowerLUT[openTag[i+1]] == 'n' {
				eq := findByte(openTag[i+2:], '=')
				if eq >= 2 && eq <= 24 {
					return false
				}
			}
		}
	}
	return (evalDocSpanMask(seg[s:s+gt+1]) & (1 << mpBitHTMLOpenTagSink)) == 0
}

func hasBenignHTMLContainerSpan(seg []byte, relFrom, relTo int32) bool {
	s, e := int(relFrom), int(relTo)
	if s < 3 || e > len(seg) || e-s < 6 {
		return false
	}
	if !(seg[s] == '"' || seg[s] == '\'') || seg[s+1] != '>' {
		return false
	}
	openLt := -1
	for k := s - 1; k >= 0 && k >= s-240; k-- {
		if seg[k] == '>' {
			break
		}
		if seg[k] == '<' {
			openLt = k
			break
		}
	}
	if openLt < 0 {
		return false
	}
	tailEnd := minInt(len(seg), e+160)
	if (evalDocSpanMask(seg[s+2:tailEnd]) & (1 << mpBitHTMLChildSink)) != 0 {
		return false
	}
	child := seg[s+2 : tailEnd]
	for i := 1; i+4 < len(child); i++ {
		if child[i] == '>' {
			break
		}
		if (child[i-1] <= ' ' || child[i-1] == '/' || child[i-1] == '"' || child[i-1] == '\'') &&
			asciiLowerLUT[child[i]] == 'o' && asciiLowerLUT[child[i+1]] == 'n' {
			eq := findByte(child[i+2:], '=')
			if eq >= 2 && eq <= 24 {
				return false
			}
		}
	}
	return true
}

func isChainEnclosedDocCode(acts ragel.ActionFacts, cid ragel.ChainID, hasDec bool) bool {
	if acts.Chain(ragel.TrackRaw, cid).Unfenced > 0 {
		_, encl := acts.ChainEnclosure(ragel.TrackRaw, cid)
		if isInlineEnclosureClean(encl, acts.ChainCellClasses(ragel.TrackRaw, cid)) {
			return true
		}
	}
	if hasDec && acts.Chain(ragel.TrackDecoded, cid).Unfenced > 0 {
		encl := acts.ChainRawEnclosure(ragel.TrackDecoded, cid)
		if isInlineEnclosureClean(encl, acts.ChainRawCellClasses(ragel.TrackDecoded, cid)) {
			return true
		}
	}
	return false
}

func isInlineEnclosureClean(encl uint16, cc uint64) bool {
	enclosed := (encl&(ragel.EnclOpenBacktick|ragel.EnclCloseBacktick) == (ragel.EnclOpenBacktick|ragel.EnclCloseBacktick)) ||
		(encl&ragel.EnclPipeRow != 0) ||
		((encl&(ragel.EnclOpenBracket|ragel.EnclCloseLink) == (ragel.EnclOpenBracket|ragel.EnclCloseLink)) && (encl&ragel.EnclLinkUnsafe) == 0)
	if !enclosed {
		return false
	}
	return !hasSmuggledInlineCell(encl, cc)
}

func hasSmuggledInlineCell(encl uint16, cc uint64) bool {
	if encl&ragel.EnclCellProse != 0 {
		return false
	}
	if encl&ragel.EnclCellOver32 != 0 {
		return true
	}
	if encl&ragel.EnclCellUnder6 != 0 {
		return false
	}
	has := func(bit uint8) bool { return (cc & (uint64(1) << bit)) != 0 }
	hasQuote := (encl & ragel.EnclCellQuote) != 0
	hasPHPSub := (cc & uint64(docCellPHPSubClass)) != 0
	hasShellDelims5 := (cc & uint64(docCellShellDelims5Class)) != 0
	hasSSTIExpr := (cc & uint64(docCellSSTIExprClass)) != 0
	return (has(mpBitScriptTag) && has(mpBitXSSSink)) ||
		(has(mpBitJNDI) && has(mpBitColonSlashSlash)) ||
		(has(mpBitPHPOpen) && hasPHPSub) ||
		(has(mpBitUnion) && has(mpBitSelect)) ||
		((hasQuote || has(mpBitDoubleDash)) && has(mpBitSQLTautOrSleep)) ||
		(hasShellDelims5 && has(mpBitUnixCmd)) ||
		(has(mpBitDoubleBrace) && hasSSTIExpr)
}

func resolveDocumentAnswers(acts ragel.ActionFacts, flags *payloadFlagIDs, ids *payloadChainIDs, q documentQuestions, hasDec bool) (a documentAnswers) {
	if q.entity {
		_, last := acts.ChainEnclosure(ragel.TrackRaw, ids.cmdShellExec)
		a.entity = last&ragel.EnclEntitySemi != 0
	}
	if q.tag {
		a.tag = acts.Flag(ragel.TrackRaw, flags.docBenignClosedTag)
	}
	if q.container {
		a.container = acts.Flag(ragel.TrackRaw, flags.docBenignHTMLContainer)
	}
	for mask := q.inline; mask != 0; mask &= mask - 1 {
		id := ragel.ChainID(bits.TrailingZeros64(mask))
		if isChainEnclosedDocCode(acts, id, hasDec) {
			a.inline |= 1 << id
		}
	}
	if q.recon {
		a.recon = isChainEnclosedDocCode(acts, ids.reconScanner, hasDec)
	}
	return a
}

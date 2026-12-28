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
	docFuzzBraceInitSt uint16
	docRelDotDotInitSt uint16
	docTagSpanEvalSpec *ragel.TagSpanEvalSpec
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
	openTagMask, err := ragel.CompileLiteralMask([]ragel.LiteralBit{
		{Bit: 0, Text: "javascript:"}, {Bit: 0, Text: "srcdoc="}, {Bit: 0, Text: "data:text/html"},
	})
	if err != nil {
		panic(err)
	}
	childSinkMask, err := ragel.CompileLiteralMask([]ragel.LiteralBit{
		{Bit: 0, Text: "<script"}, {Bit: 0, Text: "javascript:"}, {Bit: 0, Text: "vbscript:"},
		{Bit: 0, Text: "srcdoc="}, {Bit: 0, Text: "alert("}, {Bit: 0, Text: "confirm("}, {Bit: 0, Text: "prompt("},
	})
	if err != nil {
		panic(err)
	}
	docTagSpanEvalSpec = &ragel.TagSpanEvalSpec{
		ExcludedTagPrefixes: []string{"<script", "<svg", "<math"},
		OpenTagMatcher:      openTagMask,
		OpenTagRejectMask:   1,
		ChildMatcher:        childSinkMask,
		ChildRejectMask:     1,
		AttrPrefix:          [2]byte{'o', 'n'},
		AttrMinLen:          2,
		AttrMaxLen:          24,
		BackLimit:           240,
		TailLimit:           160,
	}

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
	docFuzzBraceInitSt, _, _ = docFuzztagAC.step(0, '{')
	docFuzzBraceInitSt, _, _ = docFuzztagAC.step(docFuzzBraceInitSt, '{')
	docRelDotDotInitSt, _, _ = docRelWinAC.step(0, '.')
	docRelDotDotInitSt, _, _ = docRelWinAC.step(docRelDotDotInitSt, '.')
	docRelDotDotInitSt, _, _ = docRelWinAC.step(docRelDotDotInitSt, '/')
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

	hasSelectGroup bool

	// ../ relative path chain tracking (O(1) 2-byte snapshot at chain start)
	lastDotDotEnd    int
	dotDotChainStart int
	chainPrev1       byte
	chainPrev2       byte
	chainHas2        bool
}

func (d *docContextTrackState) Reset() {
	d.inline = inlineProse{}
	d.citations = documentCitations{}
	d.click = clickSpans{}
	d.directive = directiveSpan{}
	d.mention = directiveMention{}
	d.hasSelectGroup = false
	d.lastDotDotEnd = -1
	d.dotDotChainStart = 0
	d.chainPrev1 = 0
	d.chainPrev2 = 0
	d.chainHas2 = false
}

type docWindowSlot struct {
	start  int
	end    int
	st     uint16
	hitAt  int
	mask   uint64
	active bool
}

type docWindowStepper struct {
	spec        *embedRulesSpec
	xmlSlots    [4]docWindowSlot
	xmlCnt      int
	braceActive bool
	inBrace     bool
	prevByte    byte
	braceSt     uint16
	relSens     [8]docWindowSlot
	relSensCnt  int
	relCJK      [8]docWindowSlot
	relCJKCnt   int
}

func (w *docWindowStepper) Reset() { *w = docWindowStepper{spec: w.spec} }

func enterDocWindow(ctx *ragel.ActionCtx, id ragel.SubMachineID, enteredFlag ragel.FlagID) *docWindowStepper {
	if !ctx.HasFlag(enteredFlag) {
		ctx.SetFlag(enteredFlag)
		ctx.EnterSubMachine(id)
	}
	return ctx.TrackState(id).(*docWindowStepper)
}

func (w *docWindowStepper) Step(ctx *ragel.ActionCtx, b byte) bool {
	pos := ctx.MatchStart()
	f := &w.spec.flags
	if w.xmlCnt > 0 && !ctx.HasFlag(f.xmlNsScriptSink) {
		for i := 0; i < w.xmlCnt; i++ {
			sl := &w.xmlSlots[i]
			if !sl.active || pos < sl.start {
				continue
			}
			if pos >= sl.end {
				sl.active = false
				continue
			}
			var o0 uint64
			sl.st, o0, _ = docXMLScriptSinkAC.step(sl.st, b)
			if o0 != 0 {
				ctx.SetFlag(f.xmlNsScriptSink)
				w.xmlCnt = 0
				break
			}
		}
	}
	if w.braceActive {
		if w.prevByte == '{' && b == '{' {
			w.inBrace = true
		} else if w.prevByte == '}' && b == '}' {
			w.inBrace = false
		}
		w.prevByte = b
		var o0 uint64
		w.braceSt, o0, _ = docFuzztagAC.step(w.braceSt, b)
		if o0 != 0 && w.inBrace {
			ctx.SetFlag(f.fuzztagBadInside)
		}
	}
	for i := 0; i < w.relSensCnt; i++ {
		sl := &w.relSens[i]
		if !sl.active || pos < sl.start {
			continue
		}
		if pos >= sl.end {
			sl.active = false
			continue
		}
		var o0 uint64
		sl.st, o0, _ = docRelWinAC.step(sl.st, b)
		if o0&(1<<relWinBitSens) != 0 {
			sl.hitAt = pos + 1
			sl.active = false
		}
	}
	for i := 0; i < w.relCJKCnt; i++ {
		sl := &w.relCJK[i]
		if !sl.active || pos < sl.start {
			continue
		}
		if pos >= sl.end {
			sl.active = false
			continue
		}
		var o0 uint64
		sl.st, o0, _ = docRelWinAC.step(sl.st, b)
		sl.mask |= o0
	}
	return true
}

func (w *docWindowStepper) OnEOF(ctx *ragel.ActionCtx) {
	f := &w.spec.flags
	if w.braceActive && w.inBrace {
		ctx.SetFlag(f.unclosedDoubleBrace)
	}
	invalidAt := ctx.TrackLen() + 1
	if !ctx.HasFlag(f.relPathInvalid) {
		for i := 0; i < w.relSensCnt; i++ {
			if hit := w.relSens[i].hitAt; hit > 0 {
				ctx.SetFlag(f.relPathInvalid)
				if hit < invalidAt {
					invalidAt = hit
				}
			}
		}
	}
	for i := 0; i < w.relCJKCnt; i++ {
		sl := &w.relCJK[i]
		if sl.start >= invalidAt {
			continue
		}
		if sl.mask&(1<<relWinBitExt) == 0 {
			if sl.mask&(1<<relWinBit3Dot) != 0 {
				ctx.SetFlag(f.relPathInvalid)
			} else {
				ctx.SetFlag(f.relNeedsCJK24)
			}
		}
	}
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
			closedOK, containerOK := ctx.EvalTagSpanNeighborhood(lo1, hi1, ok1, lo2, hi2, ok2, docTagSpanEvalSpec)
			if closedOK {
				ctx.SetFlag(d.spec.flags.docBenignClosedTag)
			}
			if containerOK {
				ctx.SetFlag(d.spec.flags.docBenignHTMLContainer)
			}
		}
	}
	if d.hasSelectGroup && secVecSQLExprPlan.EvalNestedSelectTrack(ctx) {
		ctx.SetFlag(d.spec.flags.scalarSubquery)
	}
	d.numericText(ctx)
	d.templateScalar(ctx)
	d.commandAssembly(ctx)
	d.markupRegion(ctx)
	if headerTransitionCandidate(ctx) && secVecHeaderLinePlan.EvalTrack(ctx) {
		ctx.SetFlag(d.spec.flags.headerTransition)
	}
	d.sqlFragment(ctx)
	if numericViewCandidate(ctx) && (secVecSQLExprPlan.EvalFoldedNumericTrack(ctx) ||
		ctx.Track() == ragel.TrackDecoded && ctx.Stats().HexUniEsc != 0 && ctx.HasFlag(d.spec.flags.escapedComparison)) {
		ctx.SetFlag(d.spec.flags.numericPredicate)
		ctx.SetFlag(d.spec.flags.encodedPredicate)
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
	f.shortShellTailCand = b.Flag("short_shell_tail_cand")
	f.docBenignClosedTag = b.Flag("doc_benign_closed_tag")
	f.docBenignHTMLContainer = b.Flag("doc_benign_html_container")

	b.ExcludeEnclosureSchemes("javascript:", "vbscript:", "data:")
	b.ObserveEnclosureCells(docCellTextPlan)

	subs.docCtx = b.RegisterTrackState("doc_context_state", true, func() ragel.TrackState {
		return &docContextTrackState{spec: m.spec}
	})
	subs.docWindow = b.RegisterTrackState("doc_window_stepper", false, func() ragel.TrackState {
		return &docWindowStepper{spec: m.spec}
	})
	docWindowEntered := b.Flag("doc_window_entered")
	m.spec.regs.directiveStart = b.ObservationReg("directive_start")
	m.spec.regs.directiveEnd = b.ObservationReg("directive_end")
	m.spec.regs.docObsFacts = b.ObservationReg("doc_obs_facts")
	m.spec.regs.shortShellEnd = b.Reg("short_shell_end")
	m.spec.regs.shortShellKind = b.Reg("short_shell_kind")
	m.inlineReferences(b)
	m.documentCitations(b)
	m.annotatedLiterals(b)
	m.directives(b)
	subs.shortShellTail = b.RegisterTrackState("short_shell_tail", true, func() ragel.TrackState {
		return &shortShellTailTrackState{spec: m.spec}
	})
	m.registerShortShellTailDFA(b)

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
					ws := enterDocWindow(ctx, subs.docWindow, docWindowEntered)
					sl := docWindowSlot{start: wStart, end: wEnd, active: true}
					if ws.xmlCnt < len(ws.xmlSlots) {
						ws.xmlSlots[ws.xmlCnt] = sl
						ws.xmlCnt++
					} else {
						ws.xmlSlots[len(ws.xmlSlots)-1] = sl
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
		ws := enterDocWindow(ctx, subs.docWindow, docWindowEntered)
		if !ws.braceActive {
			ws.braceActive = true
			ws.inBrace = true
			ws.prevByte = '{'
			ws.braceSt = docFuzzBraceInitSt
		}
	})

	// 5. Causal ../ benign relative path vs sensitive target / CJK24 windows (stepped online via docWindowStepper)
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
			if mf > 0 {
				lb := ctx.Lookbehind(2)
				dc.chainPrev1 = lb[len(lb)-1]
				dc.chainHas2 = len(lb) >= 2
				if dc.chainHas2 {
					dc.chainPrev2 = lb[0]
				}
			} else {
				dc.chainPrev1, dc.chainPrev2, dc.chainHas2 = 0, 0, false
			}
		}
		dc.lastDotDotEnd = mt

		if lead == 0 {
			ctx.SetFlag(f.relPathInvalid)
			return
		}
		ws := enterDocWindow(ctx, subs.docWindow, docWindowEntered)
		sensSlot := docWindowSlot{start: mf, end: mf + 56, st: docRelDotDotInitSt, active: true}
		if ws.relSensCnt < len(ws.relSens) {
			ws.relSens[ws.relSensCnt] = sensSlot
			ws.relSensCnt++
		} else {
			ws.relSens[len(ws.relSens)-1] = sensSlot
		}

		// Bounded O(1) 2-byte lookbehind snapshot relative to lead
		prev := dc.chainPrev1
		easyOK := prev == '(' || prev == '`' || prev == '"' || prev == '\'' ||
			(prev == '.' && (!dc.chainHas2 || dc.chainPrev2 != '.')) ||
			(prev == '/' && dc.chainHas2 && (dc.chainPrev2 == '"' || dc.chainPrev2 == '\'' || dc.chainPrev2 == '.' || isWordByte(dc.chainPrev2))) ||
			(prev == ' ' && dc.chainHas2 && dc.chainPrev2 == '-')
		if easyOK {
			return
		}
		if prev == ' ' || prev == ':' || prev >= 0x80 {
			if ws.relCJKCnt < len(ws.relCJK) {
				ws.relCJK[ws.relCJKCnt] = docWindowSlot{start: mf, end: mf + 56, st: docRelDotDotInitSt, active: true}
				ws.relCJKCnt++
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

const (
	shortShellKindA int32 = 1 << iota
	shortShellKindB
	shortShellKindC
	shortShellKindD
)

func (m *docContextModule) registerShortShellTailDFA(b *ragel.Builder) {
	f := &m.spec.flags
	r := &m.spec.regs
	tailDFA := b.DefineParallelDFA("short_esc_nl_tail", false, func(d *ragel.ParallelDFABuilder) {
		s0 := d.Start()
		sSlash0 := d.NewState("slash0")
		sPair := d.NewState("pair")
		sSlashN := d.NewState("slashN")
		sWS := d.NewState("ws")
		d.OnByte(s0, '\\', sSlash0)
		d.OnSet(sSlash0, "nNrR", sPair)
		d.OnByte(sPair, '\\', sSlashN)
		d.OnSet(sPair, " \t\n\r\v\f", sWS)
		d.OnSet(sSlashN, "nNrR", sPair)
		d.OnSet(sWS, " \t\n\r\v\f", sWS)
		d.EOFSetFlag(sPair, f.shortShellTailCand)
		d.EOFSetFlag(sWS, f.shortShellTailCand)
	})
	record := func(kind int32) func(*ragel.ActionCtx) {
		return func(ctx *ragel.ActionCtx) {
			end := int32(ctx.MatchEnd())
			if ctx.Reg(r.shortShellEnd) == end {
				ctx.SetReg(r.shortShellKind, ctx.Reg(r.shortShellKind)|kind)
			} else {
				ctx.SetReg(r.shortShellEnd, end)
				ctx.SetReg(r.shortShellKind, kind)
			}
			ctx.RestartDFA(tailDFA)
		}
	}
	b.OnPrefix(ragel.PrefixTrimSOI, true, record(shortShellKindA), `\nid`)
	b.OnPrefix(ragel.PrefixTrimSOI, true, record(shortShellKindC), `id|`, `id;`)
	b.OnMatch(ciLitGroup(b, `\nid|`, `\nid;`, `|nid`, `\nwhoami`), record(shortShellKindA))
	b.OnMatch(ciLitGroup(b,
		";id", "|id", "; id", "| id",
		"&&id", "||id", "&& id", "|| id", "& id",
		";ls", "|ls", "; ls", "| ls",
		";pwd", "|pwd", "; pwd", "| pwd",
		";rev", "|rev", "; rev", "| rev",
		";env", "|env", "; env", "| env",
		";whoami", "|whoami", ";uname", "|uname",
	), record(shortShellKindB))
	b.OnMatch(b.LitI("&id"), record(shortShellKindD))
}

type shortShellTailTrackState struct {
	spec *embedRulesSpec
}

func (s *shortShellTailTrackState) Reset() {}

func (s *shortShellTailTrackState) Step(_ *ragel.ActionCtx, _ byte) bool {
	return false
}

func (s *shortShellTailTrackState) EOFOnly() bool { return true }

func (s *shortShellTailTrackState) OnEOF(ctx *ragel.ActionCtx) {
	f := &s.spec.flags
	if !ctx.HasFlag(f.shortShellTailCand) {
		return
	}
	t, mask, valid := ctx.TrackEnvelope()
	if !valid || t.TrimLen < 5 || t.TrimLen > 64 {
		return
	}
	kind := ctx.Reg(s.spec.regs.shortShellKind)
	end := int(ctx.Reg(s.spec.regs.shortShellEnd))
	tLen := end - t.FirstNonWS
	if tLen < 3 {
		return
	}
	if kind&shortShellKindB != 0 ||
		(kind&shortShellKindA != 0 && tLen <= 36) ||
		(kind&shortShellKindC != 0 && tLen <= 8) ||
		(kind&shortShellKindD != 0 && mask[0]&(1<<'='|1<<'?') == 0) {
		ctx.SetFlag(f.trailingBareShellCmd)
	}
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

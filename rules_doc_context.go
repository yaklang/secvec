package secvec

import (
	"math/bits"

	"github.com/yaklang/minirehs"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

const (
	readTablePrefix = vecplan.ReadTablePrefix
	reportScalar    = vecplan.ReportScalar
	reportKey       = vecplan.ReportKey
	reportFilename  = vecplan.ReportFilename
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
	docRelWinAC        *miniMaskAC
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
	docRelDotDotInitSt, _, _ = docRelWinAC.step(0, '.')
	docRelDotDotInitSt, _, _ = docRelWinAC.step(docRelDotDotInitSt, '.')
	docRelDotDotInitSt, _, _ = docRelWinAC.step(docRelDotDotInitSt, '/')
}

type relCJKSlot struct {
	start int
	mask  uint64
}

type docContextTrackState struct {
	inline    inlineProse
	citations documentCitations
	click     clickSpans
	directive directiveSpan
	mention   directiveMention
	spec      *embedRulesSpec

	hasSelectGroup bool
	clickVerified  bool

	// ../ relative path chain tracking (O(1) 2-byte snapshot at chain start)
	lastDotDotEnd    int
	dotDotChainStart int
	chainPrev1       byte
	chainPrev2       byte
	chainHas2        bool
	relInvalidAt     int
	relCJK           [8]relCJKSlot
	relCJKCnt        int
}

func (d *docContextTrackState) Reset() {
	d.inline = inlineProse{}
	d.citations = documentCitations{}
	d.click = clickSpans{}
	d.directive = directiveSpan{}
	d.mention = directiveMention{}
	d.hasSelectGroup = false
	d.clickVerified = false
	d.lastDotDotEnd = -1
	d.dotDotChainStart = 0
	d.chainPrev1 = 0
	d.chainPrev2 = 0
	d.chainHas2 = false
	d.relInvalidAt = 0
	d.relCJKCnt = 0
}

func (d *docContextTrackState) Step(_ *ragel.ActionCtx, _ byte) bool {
	return false
}

func (d *docContextTrackState) EOFOnly() bool { return true }

func findDotDotSlashBytes(b []byte) int {
	for i := 0; i+2 < len(b); i++ {
		if b[i] == '.' && b[i+1] == '.' && b[i+2] == '/' {
			return i
		}
	}
	return -1
}

func (d *docContextTrackState) OnEOF(ctx *ragel.ActionCtx) {
	tr := ctx.Track()
	n := ctx.TrackLen()
	if tr == ragel.TrackRaw && d.clickVerified && ctx.HasFlag(d.spec.flags.captionRecord) {
		ctx.SetReg(d.spec.regs.docObsFacts, ctx.Reg(d.spec.regs.docObsFacts)|docObsClickMatched)
	}
	if ctx.HasFlag(d.spec.flags.hasDotDotSlash) && !ctx.HasFlag(d.spec.flags.relPathInvalid) {
		b := ctx.Lookbehind(n)
		if len(b) == n {
			lastEnd := -1
			chainStart := 0
			var prev1, prev2 byte
			has2 := false
			relInvalidAt := 0
			var relCJK [8]relCJKSlot
			relCJKCnt := 0
			for pos := 0; pos+3 <= n; {
				rel := findDotDotSlashBytes(b[pos:])
				if rel < 0 {
					break
				}
				mf := pos + rel
				mt := mf + 3
				pos = mf + 1
				if mf == 0 {
					ctx.SetFlag(d.spec.flags.relPathInvalid)
					break
				}
				pb := b[mf-1]
				if cbRelValidOrChainPrevMask[pb>>6]&(uint64(1)<<(pb&63)) == 0 {
					ctx.SetFlag(d.spec.flags.relPathInvalid)
					break
				}
				lead := mf
				if lastEnd == mf {
					lead = chainStart
				} else {
					chainStart = mf
					prev1 = pb
					has2 = mf >= 2
					if has2 {
						prev2 = b[mf-2]
					} else {
						prev2 = 0
					}
				}
				lastEnd = mt
				if lead == 0 {
					ctx.SetFlag(d.spec.flags.relPathInvalid)
					break
				}
				laEnd := mt + 53
				if laEnd > n {
					laEnd = n
				}
				stWin := docRelDotDotInitSt
				var winMask uint64
				hitAt := 0
				for k := mt; k < laEnd; k++ {
					var o0 uint64
					stWin, o0, _ = docRelWinAC.step(stWin, b[k])
					winMask |= o0
					if hitAt == 0 && o0&(1<<relWinBitSens) != 0 {
						hitAt = k + 1
					}
				}
				if hitAt > 0 && (relInvalidAt == 0 || hitAt < relInvalidAt) {
					relInvalidAt = hitAt
				}
				easyOK := prev1 == '(' || prev1 == '`' || prev1 == '"' || prev1 == '\'' ||
					(prev1 == '.' && (!has2 || prev2 != '.')) ||
					(prev1 == '/' && has2 && (prev2 == '"' || prev2 == '\'' || prev2 == '.' || isWordByte(prev2))) ||
					(prev1 == ' ' && has2 && prev2 == '-')
				if easyOK {
					continue
				}
				if prev1 == ' ' || prev1 == ':' || prev1 >= 0x80 {
					if relCJKCnt < len(relCJK) {
						relCJK[relCJKCnt] = relCJKSlot{start: mf, mask: winMask}
						relCJKCnt++
					}
					continue
				}
				ctx.SetFlag(d.spec.flags.relPathInvalid)
				break
			}
			if !ctx.HasFlag(d.spec.flags.relPathInvalid) {
				if relInvalidAt > 0 {
					ctx.SetFlag(d.spec.flags.relPathInvalid)
				}
				if relCJKCnt > 0 {
					invalidAt := n + 1
					if relInvalidAt > 0 {
						invalidAt = relInvalidAt
					}
					for i := 0; i < relCJKCnt; i++ {
						sl := &relCJK[i]
						if sl.start >= invalidAt {
							continue
						}
						if sl.mask&(1<<relWinBitExt) == 0 {
							if sl.mask&(1<<relWinBit3Dot) != 0 {
								ctx.SetFlag(d.spec.flags.relPathInvalid)
							} else {
								ctx.SetFlag(d.spec.flags.relNeedsCJK24)
							}
						}
					}
				}
			}
		}
	}
	st := ctx.Stats()
	if tr == ragel.TrackRaw && !st.HasFences && st.NullBytes == 0 && st.B64Len == 0 && st.BidiMarkHits == 0 && st.ValidUTF8 &&
		(d.citations.n > 0 || d.citations.formats >= 2 || ctx.HasFlag(d.spec.flags.annotatedLiterals)) {
		if d.evalDocumentReference(ctx, st, n) {
			ctx.SetFlag(d.spec.flags.docRefSuppressed)
		}
	}
	if tr == ragel.TrackRaw && st.Freq['>'] != 0 {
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
	if tr == ragel.TrackBase64 || n < 3 {
		return
	}
	m := &st.RawByteMask
	var t ragel.TrackTrimStats
	var hasEnv bool
	if tr == ragel.TrackRaw && st.BytesTotal == n {
		t, hasEnv = st.RawTrim, true
	} else if tr == ragel.TrackDecoded {
		m = &st.NormByteMask
		if st.HasDecoded && st.NormLen == n {
			t, hasEnv = st.NormTrim, true
		}
	}
	valid := hasEnv && t.TrimLen > 0 && t.FirstNonWS == t.LeadWS && t.LeadWS >= 0 && t.LastNonWS == n-1-t.TrailWS && t.TrailWS >= 0 && t.LastNonWS+1-t.FirstNonWS == t.TrimLen
	if sqlFragmentCandidateEnv(ctx, tr, n, st, t, m, valid, d.spec.flags.sqlQuotedNameSOI) {
		out := secVecSQLExprPlan.EvalSQLScalarTrack(ctx)
		switch out.Role {
		case ragel.SQLRolePredicate:
			ctx.SetFlag(d.spec.flags.numericPredicate)
		case ragel.SQLRoleOrdinal:
			ctx.SetFlag(d.spec.flags.numericOrdinals)
		case ragel.SQLRoleFragment:
			ctx.SetFlag(d.spec.flags.sqlFragment)
		case ragel.SQLRoleInterruptedClause:
			ctx.SetFlag(d.spec.flags.interruptedClause)
		}
		if out.Role != 0 && out.Encoded {
			ctx.SetFlag(d.spec.flags.encodedPredicate)
		}
	}
	if n < 5 {
		return
	}
	if n <= maxNumericView {
		needTmpl := !valid
		if valid && t.TrimLen >= 5 {
			b0 := t.FirstByte
			if (m[2]|m[3]) != 0 || m[0]&(1<<'\r') != 0 {
				needTmpl = b0 >= 0x80 || b0 == '{' || b0 == '$' || b0 == '#' || b0 == '%' || b0 == '*' || b0 == '@' || b0 == '<' || b0 == '_'
			} else {
				switch b0 {
				case '{', '$', '#', '%', '*':
					needTmpl = t.LastByte == '}'
				case '@':
					needTmpl = t.LastByte == '}' || t.LastByte == ')'
				case '<':
					needTmpl = t.LastByte == '>'
				case '_':
					needTmpl = t.TrimLen >= 9 && t.LastByte == '_'
				}
			}
		}
		if needTmpl {
			d.templateScalar(ctx)
		}
	}
	if n <= 512 {
		if m[1]&(1<<(0x60&63)|1<<('^'&63)) != 0 ||
			m[0]&(1<<'%'|1<<'!') != 0 && m[0]&(1<<'&'|1<<'(') != 0 ||
			m[0]&(1<<'$'|1<<':') == 1<<'$'|1<<':' && m[1]&(1<<('{'&63)|1<<('}'&63)) == 1<<('{'&63)|1<<('}'&63) {
			k := secVecTokenAssemblyPlan.EvalTrack(ctx)
			if k == ragel.TokenAssemblySlice {
				ctx.SetFlag(d.spec.flags.sliceProgram)
			} else if escapedNativeProgramTrack(ctx) {
				ctx.SetFlag(d.spec.flags.nativeWord)
			} else if k == ragel.TokenAssemblyBinding {
				ctx.SetFlag(d.spec.flags.nativeBinding)
			}
		}
		if (m[0]&(1<<':') != 0 || m[1]&(1<<('H'-64)|1<<('h'-64)) != 0) &&
			(m[0]&(1<<'\n'|1<<'\r'|1<<'\v'|1<<'\f') != 0 || m[3]&(1<<(0xc2&63)|1<<(0xe2&63)) != 0) &&
			secVecHeaderLinePlan.EvalTrack(ctx) {
			ctx.SetFlag(d.spec.flags.headerTransition)
		}
	}
	if n >= 6 && m[0]&(1023<<'0') != 0 {
		const gap = 1<<' ' | 1<<'\t' | 1<<'\f' | 1<<'\v'
		const initial = 1<<('A'-64) | 1<<('O'-64) | 1<<('D'-64) | 1<<('G'-64) | 1<<('X'-64)
		const comment = 1<<'/' | 1<<'*'
		if m[1]&(initial|initial<<32) != 0 &&
			(m[0]&gap != 0 || n <= maxNumericView && m[0]&comment == comment) &&
			(m[0]&(1<<'=') != 0 || !valid || t.LeadWS > 0 || jsonDigit(t.FirstByte) || t.FirstByte <= ' ') {
			f := &d.spec.flags
			switch secVecSQLExprPlan.EvalNumericTextTrack(ctx, f.joinedKeyword) {
			case ragel.NumericTextPredicate:
				ctx.SetFlag(f.numericPredicate)
			case ragel.NumericTextOrdinal:
				ctx.SetFlag(f.numericOrdinals)
			case ragel.NumericTextIntOp:
				ctx.SetFlag(f.integerOperation)
			case ragel.NumericTextDisplay:
				ctx.SetFlag(f.numericDisplay)
			}
		}
	}
	if n >= 7 && n <= maxNumericView && valid && t.LeadWS == 0 {
		p0 := t.FirstByte
		numView := (tr == ragel.TrackDecoded && st.HexUniEsc != 0 && jsonDigit(p0)) ||
			((p0 == 0xef || jsonDigit(p0)) &&
				(m[3]&(1<<(0xef-192)|1<<(0xe3-192)) != 0 || m[2]&(1<<(0xa0-128)) != 0))
		if numView && (secVecSQLExprPlan.EvalFoldedNumericTrack(ctx) ||
			tr == ragel.TrackDecoded && st.HexUniEsc != 0 && ctx.ClassifyTrack(sqlEscapedCmpPlan) != 0) {
			ctx.SetFlag(d.spec.flags.numericPredicate)
			ctx.SetFlag(d.spec.flags.encodedPredicate)
		}
	}
	if tr == ragel.TrackRaw && n >= 16 && n <= maxMarkupRegion {
		d.markupRegion(ctx)
	}
}

func (d *docContextTrackState) evalDocumentReference(c *ragel.ActionCtx, st *ragel.StreamStats, n int) bool {
	id, fl := &d.spec.ids, &d.spec.flags
	if c.HasFlag(fl.annotatedLiterals) &&
		st.URLEncBytes == 0 && st.HTMLEntCount == 0 && st.HexUniEsc == 0 && st.NestedLayers <= 1 && st.HighBytes == 0 &&
		st.Freq['['] >= 4 && st.Freq['['] == st.Freq[']'] && st.QuotesDouble >= 10 {
		b := c.Lookbehind(n)
		if len(b) == n {
			for _, cid := range [...]ragel.ChainID{id.cmdWinPS, id.cmdShellExec} {
				from, to, ok := c.UnfencedSpan(cid)
				if !ok || c.UnfencedHits(cid) != 1 || !c.OnlyUnfencedHits(uint64(1)<<cid) {
					continue
				}
				f, t := int(from), int(to)
				if f < 2 || t <= f || t > n {
					continue
				}
				if cid == id.cmdWinPS {
					if b[f-2] == ']' && b[f-1] == ' ' && t+4 <= n &&
						b[t] == ' ' && b[t+1] == '`' && b[t+2] == '"' && b[t+3] == ',' {
						return true
					}
				} else {
					if b[f-2] == '"' && b[f-1] == ' ' && t-f >= 3 &&
						b[f] == '&' && b[f+1] == '&' && b[f+2] == ' ' &&
						t+4 < n && b[t] == '-' && isASCIIAlphaByte(b[t+1]) && b[t+2] == ' ' {
						i := t + 3
						for i < n && i-t < 48 && (isASCIIAlphaByte(b[i]) || jsonDigit(b[i]) || b[i] == '-' || b[i] == '_' || b[i] == '.') {
							i++
						}
						if i > t+3 && i+9 <= n && streamHasPrefixBytes(b[i:], []byte(" [string ")) {
							return true
						}
					}
				}
			}
		}
	}
	if d.citations.formats >= 2 && !st.HasDecoded && st.Freq[':']+st.Freq['='] > 0 &&
		!c.HasFlag(fl.templateOperand) && c.Slot(d.spec.slots.arithProbeScore) == 0 {
		fmts := int(d.citations.formats)
		if st.QuotesDouble >= fmts*2 &&
			int(c.UnfencedHits(id.sstiReflect)) == fmts &&
			int(c.UnfencedHits(id.sstiExprGadget)) <= fmts &&
			c.OnlyUnfencedHits((uint64(1)<<id.sstiExprGadget)|(uint64(1)<<id.sstiReflect)) {
			return true
		}
	}
	x := &d.citations
	if x.n == 0 || int(x.n) > len(x.at) || st.HasDecoded {
		return false
	}
	commands := int(c.UnfencedHits(id.cmdShellExec))
	topics := int(c.UnfencedHits(id.sqlErrorSys))
	if commands+topics != int(x.n) {
		return false
	}
	b := c.Lookbehind(n)
	if len(b) != n {
		return false
	}
	allowed := (uint64(1) << id.cmdShellExec) | (uint64(1) << id.sqlErrorSys)
	if sqlFrom, sqlTo, ok := c.UnfencedSpan(id.sqlSelectFrom); ok {
		kwFrom, kwTo, found := c.UnfencedSpan(id.sqlErrorSys)
		if found && topics == 1 && commands == 0 &&
			c.OnlyUnfencedHits(allowed|(uint64(1)<<id.sqlSelectFrom)) &&
			x.query.references(b, payloadSpan{from: int(kwFrom), to: int(kwTo)}, payloadSpan{from: int(sqlFrom), to: int(sqlTo)}) {
			return true
		}
		return false
	}
	if !c.OnlyUnfencedHits(allowed) || c.HasFlag(fl.hardCmdUnix) || c.HasFlag(fl.hardCmdWin) || c.HasFlag(fl.hardSQLCore) {
		return false
	}
	for _, pos := range x.at[:x.n] {
		a := int(pos)
		if a >= n {
			return false
		}
		if b[a] == '$' {
			if !inlineToolPathStream(b, a) {
				return false
			}
			commands--
		} else {
			if !topicLineStream(b, a) {
				return false
			}
			topics--
		}
	}
	return commands == 0 && topics == 0
}

func inlineToolPathStream(b []byte, start int) bool {
	if start < 5 || b[start-1] != ' ' || !streamHasPrefixBytes(b[start:], []byte("$(which ")) {
		return false
	}
	isCmdByte := func(c byte) bool {
		return isASCIIAlphaByte(c) || jsonDigit(c) || c == ' ' || c == '-' || c == '_' || c == '.' || c == '/'
	}
	a := start - 2
	for a >= 0 && start-a <= 48 && b[a] != '`' {
		if !isCmdByte(b[a]) {
			return false
		}
		a--
	}
	if a < 0 || b[a] != '`' || (a > 0 && !trimWSLUT[b[a-1]]) || !isASCIIAlphaByte(b[a+1]) ||
		b[start-4] != ' ' || b[start-3] != '-' || !isASCIIAlphaByte(b[start-2]) {
		return false
	}
	i := start + 8
	name := i
	for i < len(b) && i-name < 32 && (isASCIIAlphaByte(b[i]) || jsonDigit(b[i]) || b[i] == '-') {
		i++
	}
	if i == name || i >= len(b) || b[i] != ')' || !isASCIIAlphaByte(b[name]) {
		return false
	}
	for i++; i < len(b) && i-name < 96; i++ {
		if b[i] == '`' {
			return true
		}
		if !isCmdByte(b[i]) {
			return false
		}
	}
	return false
}

func topicLineStream(b []byte, a int) bool {
	lo := a - 48
	if lo < 0 {
		lo = 0
	}
	start := b[lo:a]
	if i := streamLastIndexByte(start, '\n'); i >= 0 {
		start = start[i+1:]
	} else if len(start) != a {
		return false
	}
	hi := a + 64
	if hi > len(b) {
		hi = len(b)
	}
	end := b[a:hi]
	if i := streamIndexByte(end, '\n'); i >= 0 {
		end = end[:i]
	} else if a+len(end) != len(b) {
		return false
	}
	if len(end) > 0 && end[len(end)-1] == '\r' {
		end = end[:len(end)-1]
	}
	if !streamHasPrefixFold(end, "case when ") {
		return false
	}
	end = end[len("case when "):]
	if len(start) == 2 && start[0] == '*' && start[1] == '*' && len(end) >= 2 && end[len(end)-2] == '*' && end[len(end)-1] == '*' {
		end = end[:len(end)-2]
	} else if !streamHasPrefixBytes(start, []byte("- ")) || !plainCaption(start[2:]) {
		return false
	}
	return plainCaption(end)
}

func (m *docContextModule) Register(b *ragel.Builder) {
	m.contextPrefixes(b)
	m.spec.flags.readTablePrefix, m.spec.regs.reportQuery, m.spec.regs.reportTail = vecplan.DeclareReport(b)
	m.scalarStreamRules(b)
	m.morphemeStreamRules(b)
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
	attributes := vecplan.DeclareActiveAttributes(b)
	m.spec.regs.attributeStart, m.spec.regs.attributeEnd = attributes.Start, attributes.End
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
	f.uaMozilla5 = b.ObservationFlag()
	f.uaBrowserEngine = b.ObservationFlag()
	f.uaScannerTool = b.ObservationFlag()
	f.uaAICLIAgent = b.ObservationFlag()
	f.uaSDKClient = b.ObservationFlag()
	b.RuleFlag(f.uaMozilla5, b.LitI("mozilla/5.0"))
	b.RuleFlag(f.uaBrowserEngine, ciLitGroup(b,
		"applewebkit", "gecko", "chrome/", "firefox/", "safari/", "edg/",
	))
	b.RuleFlag(f.uaScannerTool, ciLitGroup(b,
		"sqlmap", "nuclei", "nikto", "nmap", "masscan", "zgrab", "gobuster", "dirbuster",
		"ffuf", "wfuzz", "feroxbuster", "xray", "awvs", "burp", "acunetix", "nessus",
	))
	b.RuleFlag(f.uaAICLIAgent, ciLitGroup(b,
		"claude", "gpt", "agent", "mcp", "langchain", "python-httpx", "python-requests",
		"aiohttp", "go-http-client", "curl/", "wget/",
	))
	b.RuleFlag(f.uaSDKClient, ciLitGroup(b,
		"okhttp", "axios/", "prometheus/", "kube-probe/",
	))

	b.ExcludeEnclosureSchemes("javascript:", "vbscript:", "data:")
	b.DecodeSplitPrefixes("ftp", "jar", "rmi", "php", "http", "data", "file", "ldap", "dict", "https", "ldaps", "gopher", "vbscript", "javascript")
	b.ObserveEnclosureCells(docCellTextPlan)

	subs.docCtx = b.RegisterTrackState("doc_context_state", true, func() ragel.TrackState {
		return &docContextTrackState{spec: m.spec}
	})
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
	registerColdProofRules(b, m.spec)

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
					la := ctx.Lookahead(160)
					j := 0
					for j < len(la) && ctx.MatchEnd()+j < tagStart+20 {
						ch := la[j]
						if isASCIIAlphaByte(ch) || (ch >= '0' && ch <= '9') || ch == '-' || ch == ':' {
							j++
						} else {
							break
						}
					}
					winEnd := j + 140
					if winEnd > len(la) {
						winEnd = len(la)
					}
					var st uint16
					for idx := j; idx < winEnd; idx++ {
						var o0 uint64
						st, o0, _ = docXMLScriptSinkAC.step(st, la[idx])
						if o0 != 0 {
							ctx.SetFlag(f.xmlNsScriptSink)
							return
						}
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

	// 4. Causal {{ ... }} & fuzztag checks — 100% pure C99 DFAs (zero Go yields).
	b.RuleFlag(f.doubleBraceOpen, b.Lit("{{"))
	b.RuleFlag(f.nonPropDoubleBrace, b.GuardPrevNot('=', b.GuardPrevNot('$', b.Lit("{{"))))
	unclosedBraceDFA := b.DefineParallelDFA("doc_unclosed_brace_dfa", false, func(d *ragel.ParallelDFABuilder) {
		sIn := d.Start()
		sOneClose := d.NewState("one_close")
		d.OnAny(sIn, sIn)
		d.OnByte(sIn, '}', sOneClose)
		d.OnAny(sOneClose, sIn)
		d.OnByte(sOneClose, '}', ragel.DeadDFAState)
		d.OnEOFState(sIn, ragel.EffectSetFlag(f.unclosedDoubleBrace))
		d.OnEOFState(sOneClose, ragel.EffectSetFlag(f.unclosedDoubleBrace))
	})
	b.RuleRestartDFA(unclosedBraceDFA, b.Lit("{{"))
	const fuzztagInsideExpr = `(?i:(?:[^}]|\}[^}])*(?:__|\("|\('|config|self|request|lipsum|cycler|joiner|namespace|popen|runtime|processbuilder|constructor|\|attr|freemarker|exec\(|system\(|java\.|os\.|settings|application|hex_decode|base64_decode|passthru|shell_exec))`
	fuzztagDFA, err := b.DefineASCIIDFA("doc_fuzztag_inside", false, fuzztagInsideExpr, 1024, ragel.EffectSetFlag(f.fuzztagBadInside))
	if err != nil {
		panic(err)
	}
	b.RuleRestartDFA(fuzztagDFA, b.GuardFlagClear(f.fuzztagBadInside, b.Lit("{{")))

	// 5. Causal ../ benign relative path vs sensitive target / CJK24 windows (evaluated
	// with zero mid-scan C99 yields: immediate structural rejections stay pure-C99
	// RuleFlags, and the bounded 53B lookahead/CJK check runs in docCtx.OnEOF).
	b.RuleFlag(f.hasDotDotSlash, b.Lit("../"))
	b.RuleFlag(f.relPathInvalid, b.GuardPrevBoundary(cbRelInvalidPrevMask, b.Lit("../")))
	b.RuleFlag(f.relPathInvalid, b.Lit("..../"))
	b.RuleFlag(f.relPathInvalid, b.GuardPrevBoundary(cbRelInvalidSlashPrevMask, b.Lit("/../")))

	registerRegionEOFGuards(b, m.spec)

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
	bsMask := ragel.BuildByteSetMask("\\")
	b.OnPrefix(ragel.PrefixTrimSOI, true, record(shortShellKindA), `\nid`)
	b.OnPrefix(ragel.PrefixTrimSOI, true, record(shortShellKindC), `id|`, `id;`)
	b.OnMatch(b.GuardNextInSet(bsMask, ciLitGroup(b, `\nid|`, `\nid;`, `|nid`, `\nwhoami`)), record(shortShellKindA))
	b.OnMatch(b.GuardNextInSet(bsMask, ciLitGroup(b,
		";id", "|id", "; id", "| id",
		"&&id", "||id", "&& id", "|| id", "& id",
		";ls", "|ls", "; ls", "| ls",
		";pwd", "|pwd", "; pwd", "| pwd",
		";rev", "|rev", "; rev", "| rev",
		";env", "|env", "; env", "| env",
		";whoami", "|whoami", ";uname", "|uname",
	)), record(shortShellKindB))
	b.OnMatch(b.GuardNextInSet(bsMask, b.LitI("&id")), record(shortShellKindD))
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
	enclosed := (encl&(ragel.EnclOpenBacktick|ragel.EnclCloseBacktick) == (ragel.EnclOpenBacktick | ragel.EnclCloseBacktick)) ||
		(encl&ragel.EnclPipeRow != 0) ||
		((encl&(ragel.EnclOpenBracket|ragel.EnclCloseLink) == (ragel.EnclOpenBracket | ragel.EnclCloseLink)) && (encl&ragel.EnclLinkUnsafe) == 0)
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

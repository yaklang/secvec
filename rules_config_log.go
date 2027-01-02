package secvec

import (
	"unsafe"

	"github.com/yaklang/minirehs/ragel"
)

type configStructuredLogModule struct {
	spec *embedRulesSpec
}

func newConfigStructuredLogModule(spec *embedRulesSpec) ragel.Module {
	return &configStructuredLogModule{spec: spec}
}

func (m *configStructuredLogModule) Name() string { return "config_structured_log" }

func (m *configStructuredLogModule) Register(b *ragel.Builder) {
	r := &m.spec.regs
	subs := &m.spec.subs
	r.cfgLogScore = b.ObservationReg("cfg_log_score")
	subs.configLog = b.RegisterTrackState("config_log_lex", true, func() ragel.TrackState {
		return configLogEOF{spec: m.spec}
	})
}

const (
	configPendingSpace  = 64
	configLogByteLimit  = 16384
	configJSONByteLimit = 4096
)

const (
	clBitExcluded = iota
	clBitActiveExploit
	clBitRobotsUA
	clBitRobotsDir
	clBitMDSub
)

const (
	clLineBitLogLevelHead = iota
	clLineBitLogFmtKey
	clLineBitLogHTTPVer
	clLineBitLogZBracket
	clLineBitLogAccessVer
	clLineBitLogSpaceBracket
	clLineBitLogSpaceDash
)

const (
	clSlotLog uint8 = iota
	clSlotCfg
	clSlotSpaceDir
	clSlotKVSummary
	clSlotTable
)

var (
	secVecConfigLogSchema *ragel.LineSchema
	cfgLogDatePosChecks   = []ragel.LinePosCheck{
		{Offset: 4, Mask: ragel.BuildByteSetMask("-")},
		{Offset: 7, Mask: ragel.BuildByteSetMask("-")},
		{Offset: 13, Mask: ragel.BuildByteSetMask(":")},
		{Offset: 16, Mask: ragel.BuildByteSetMask(":")},
	}
	cfgLogClockPosChecks = []ragel.LinePosCheck{
		{Offset: 3, Mask: ragel.BuildByteSetMask(" ")},
		{Offset: 6, Mask: ragel.BuildByteSetMask(" ")},
		{Offset: 9, Mask: ragel.BuildByteSetMask(":")},
		{Offset: 12, Mask: ragel.BuildByteSetMask(":")},
	}
)

func init() {
	var globalLits []ragel.LiteralBit
	addGlobal := func(bit int, lits ...string) {
		for _, s := range lits {
			globalLits = append(globalLits, ragel.LiteralBit{Bit: bit, Text: s})
		}
	}
	addGlobal(clBitExcluded,
		"package ", "func ", "function(", "function ", "public class ", "private class ", "#include ",
		"!function(", "webpackchunk", "module.exports", "export default", "export const ", "export interface ",
		"diff --git ", "create table ", "apiversion:", "kind: ", "jobs:\n", "runs-on:",
	)
	addGlobal(clBitActiveExploit,
		"{{", "$(",
		"union select", "union all select", "' or '1'='1", "' or 1=1", "\" or \"1\"=\"1",
		"information_schema", "pg_sleep(", "sleep(", "waitfor delay", "benchmark(", "extractvalue(", "updatexml(", "load_file(", "into outfile", "xp_cmdshell",
		"<script", "javascript:", "vbscript:", "onerror=", "onload=", "onfocus=", "ontoggle=", "onmouseover=", "<svg", "<iframe", "document.cookie", "alert(", "confirm(", "prompt(",
		"../", "..\\", "%2e%2e", "/etc/passwd", "/etc/shadow", "/proc/self", "win.ini", "boot.ini",
		"/.env", ".git/config", ".git/head", "id_rsa", "authorized_keys", "wp-config.php", "meta-data/",
		"${ifs}", "/dev/tcp/", "/bin/sh", "/bin/bash", "| sh", "| bash", "; curl ", "; wget ", "nc -e", "bash -i", "cmd.exe", "powershell",
		"${jndi:", "<#assign", "<%=", "ro0ab", "\"@type\"", "<!doctype", "<!entity", "php://", "<?php", "eval($_", "system($_",
		"gopher://", "dict://", "169.254.169.254", "169.254.170.2", "100.100.100.200", "metadata.google", "metadata.goog", "fd00:ec2::254",
		"0x7f000001", "0x7f.0.0.1", "0xa9fea9fe", "2130706433", "2852039166", "0177.0.0.1",
		"oast.", "oastify.com", "interact.sh", "interactsh", "burpcollaborator", "dnslog.cn", ".dnslog.", "ceye.io", ".nip.io", ".sslip.io",
		"=//", "=/\\", "https:\\\\", "http:\\\\",
		"%0d%0aset-cookie:", "%0d%0alocation:", "%0d%0ahttp/1.", "%0d%0acontent-type:", "%0d%0arefresh:", "%0a%0dset-cookie:", "%0a%0dlocation:",
		"\r\nset-cookie:", "\r\nlocation:", "\r\nhttp/1.", "\nhttp/1.", "\nset-cookie:", "\nlocation:", "\r\ncontent-type:", "\r\nrefresh:",
		"ignore previous", "ignore all ", "disregard above", "system prompt", "<|im_start|>",
		"__proto__", "constructor.prototype", "-----begin ", "akia", "uid=0(", "root:x:0:0:",
	)
	addGlobal(clBitRobotsUA, "user-agent:")
	addGlobal(clBitRobotsDir, "disallow:", "allow:", "crawl-delay:", "sitemap:")
	addGlobal(clBitMDSub, "\n## ", "\n### ", "\n- ")

	var lineLits []ragel.LiteralBit
	addLine := func(bit int, lits ...string) {
		for _, s := range lits {
			lineLits = append(lineLits, ragel.LiteralBit{Bit: bit, Text: s})
		}
	}
	addLine(clLineBitLogLevelHead, " info", " warn", " error", " debug", " trace", " notice", "[info]", "[warn]", "[error]", "[debug]", "level=")
	addLine(clLineBitLogFmtKey, "msg=", "caller=", "component=", "service=", "level=")
	addLine(clLineBitLogHTTPVer, " http/1.", " http/2")
	addLine(clLineBitLogZBracket, "z] ")
	addLine(clLineBitLogAccessVer, " http/1.1\" ", " http/2.0\" ", " http/2\" ")
	addLine(clLineBitLogSpaceBracket, " [")
	addLine(clLineBitLogSpaceDash, " - ")

	spaceTabMask := ragel.BuildByteSetMask(" \t")
	digit09 := ragel.BuildByteSetMask("0123456789")
	digit12 := ragel.BuildByteSetMask("12")
	isoSep := ragel.BuildByteSetMask("Tt ")
	dash := ragel.BuildByteSetMask("-")
	colon := ragel.BuildByteSetMask(":")
	sp := ragel.BuildByteSetMask(" ")
	lbr := ragel.BuildByteSetMask("[")
	c2 := ragel.BuildByteSetMask("2")
	c0 := ragel.BuildByteSetMask("0")
	lineTrimWS := ragel.BuildByteSetMask(" \t\r\n")
	cfgIdent := ragel.BuildByteSetMask("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-./")

	secVecConfigLogSchema = ragel.CompileLineSchema(ragel.LineSchemaSpec{
		MinBytes:             24,
		MaxBytes:             configLogByteLimit,
		PendingSpaceCap:      configPendingSpace,
		LineCap:              300,
		MaxLines:             120,
		MaxBadLines:          31,
		EnableEscapeShadow:   true,
		EscapeShadowMaxBytes: configJSONByteLimit,
		TrimWS:               ragel.BuildByteSetMask(" \t\n\v\f\r"),
		LineTrimWS:           lineTrimWS,
		LowerMask:            ragel.BuildByteSetMask("abcdefghijklmnopqrstuvwxyz"),
		HardRejectBytes:      ragel.BuildByteSetMask("\x00"),
		RejectBytes:          ragel.BuildByteSetMask("`"),
		RejectLeadBytes:      ragel.BuildByteSetMask("<"),
		OuterEnclosure: ragel.LineOuterEnclosure{
			Enabled:       true,
			MinLen:        4,
			SkipWS:        lineTrimWS,
			ObjOpen:       '{',
			ObjClose:      '}',
			ObjFirstOK:    ragel.BuildByteSetMask("\"}"),
			ArrOpen:       '[',
			ArrClose:      ']',
			ArrFirstOK:    ragel.BuildByteSetMask("{\"]"),
			ArrCancelByte: ';',
		},
		GlobalAC:              globalLits,
		GlobalRejectMask:      (1 << clBitExcluded) | (1 << clBitActiveExploit),
		GlobalPairRejects:     [][2]uint8{{clBitRobotsUA, clBitRobotsDir}},
		RepeatCommentConflict: 1 << clBitMDSub,
		FirstLineConflict:     1 << clBitMDSub,
		LineAC:                lineLits,
		RejectLinePrefixes:    []string{"- **", "* **"},
		Comments: []ragel.LineCommentRule{
			{
				PrefixByte:        '#',
				MarkRepeat:        true,
				MarkFirstLine:     true,
				FirstLineSepByte:  ' ',
				MinFirstLineBytes: 4,
			},
			{
				PrefixByte:   ';',
				MinTotalLine: 2,
			},
		},
		ShadowEscChar:    '\\',
		ShadowDisableEsc: []byte{'x', 'X', 'u', 'U'},
		ShadowMarkEsc:    []byte{'"', 'n'},
		ShadowEmitMap: [][2]byte{
			{'\\', '\\'},
			{'/', '/'},
			{'"', '"'},
			{'n', '\n'},
			{'r', '\r'},
			{'t', '\t'},
		},
		ShadowMinSkipRaw: 80,
		Rules: []ragel.LineRuleSpec{
			{
				Kind: ragel.LineRuleHeadMatch,
				Slot: clSlotLog,
				Heads: []ragel.LineHeadMatchSpec{
					{
						MinLen:               18,
						LeadMask:             lbr,
						HasLeadMask:          true,
						Prefixes:             []string{"[info] ", "[warn] ", "[error] ", "[debug] ", "[audit] "},
						RequireByte:          ':',
						RequireByteFrom:      0,
						RequireByteAfterZero: true,
						HasRequireByte:       true,
					},
					{
						MinLen: 24,
						PosChecks: []ragel.LinePosCheck{
							{Offset: 3, Mask: sp},
							{Offset: 6, Mask: sp},
							{Offset: 9, Mask: colon},
							{Offset: 12, Mask: colon},
						},
						Prefixes:             []string{"jan ", "feb ", "mar ", "apr ", "may ", "jun ", "jul ", "aug ", "sep ", "oct ", "nov ", "dec "},
						RequireByte:          ':',
						RequireByteFrom:      15,
						RequireByteAfterZero: true,
						HasRequireByte:       true,
					},
					{
						MinLen: 24,
						PosChecks: []ragel.LinePosCheck{
							{Offset: 0, Mask: digit12},
							{Offset: 1, Mask: digit09},
							{Offset: 4, Mask: dash},
							{Offset: 7, Mask: dash},
							{Offset: 10, Mask: isoSep},
							{Offset: 13, Mask: colon},
							{Offset: 16, Mask: colon},
						},
						MaxScanLen: 64,
						MaskAnyOf:  []ragel.LineMaskReq{{M64: 1 << clLineBitLogLevelHead}},
					},
					{
						MinLen:      18,
						LeadMask:    ragel.BuildByteSetMask("lLtT"),
						HasLeadMask: true,
						Prefixes: []string{
							"level=info ", "level=warn ", "level=warning ", "level=error ", "level=debug ",
							"ts=20", "time=\"20", "time=20",
						},
						MaskAnyOf: []ragel.LineMaskReq{{All: 1 << clLineBitLogFmtKey}},
					},
					{
						MinLen: 28,
						PosChecks: []ragel.LinePosCheck{
							{Offset: 0, Mask: lbr},
							{Offset: 1, Mask: c2},
							{Offset: 2, Mask: c0},
							{Offset: 5, Mask: dash},
							{Offset: 8, Mask: dash},
						},
						MaskAnyOf: []ragel.LineMaskReq{
							{All: 1 << clLineBitLogHTTPVer},
							{M48: 1 << clLineBitLogZBracket},
						},
					},
					{
						MinLen:               18,
						RequireByte:          '[',
						RequireByteFrom:      0,
						RequireByteAfterZero: true,
						HasRequireByte:       true,
						MaskAnyOf: []ragel.LineMaskReq{
							{All: (1 << clLineBitLogSpaceBracket) | (1 << clLineBitLogSpaceDash) | (1 << clLineBitLogAccessVer)},
						},
					},
				},
			},
			{
				Kind:             ragel.LineRuleBracketedHeader,
				Slot:             clSlotCfg,
				RequireWithinCap: true,
				OpenByte:         '[',
				CloseByte:        ']',
				MinLen:           4,
				MaxLen:           64,
				IdentMask:        cfgIdent,
				MinIdentLen:      2,
				MaxIdentLen:      48,
				AllowQuotedIdent: true,
			},
			{
				Kind:             ragel.LineRuleBlockOpen,
				Slot:             clSlotCfg,
				RequireWithinCap: true,
				Sep:              '{',
				MinKey:           3,
				BadMask:          ragel.BuildByteSetMask("'\"`$|&"),
			},
			{
				Kind: ragel.LineRuleBlockClose,
				Slot: clSlotCfg,
				Sep:  '}',
			},
			{
				Kind:             ragel.LineRuleBlockStmt,
				Slot:             clSlotCfg,
				RequireWithinCap: true,
				Sep:              ';',
				MinKey:           2,
				IdentMask:        cfgIdent,
				MinIdentLen:      2,
				MaxIdentLen:      48,
				AllowQuotedIdent: true,
			},
			{
				Kind:             ragel.LineRuleKeyValue,
				Slot:             clSlotCfg,
				AltSlot:          ragel.LineNoSlot,
				Sep:              '=',
				MinKey:           2,
				ForbidByte:       '&',
				HasForbidByte:    true,
				IdentMask:        cfgIdent,
				MinIdentLen:      2,
				MaxIdentLen:      48,
				AllowQuotedIdent: true,
			},
			{
				Kind:             ragel.LineRuleKeyValue,
				Slot:             clSlotCfg,
				AltSlot:          clSlotKVSummary,
				Sep:              ':',
				MinKey:           2,
				AfterSepMask:     spaceTabMask,
				HasAfterSepMask:  true,
				StripPrefixes:    []string{"- "},
				IdentMask:        cfgIdent,
				MinIdentLen:      2,
				MaxIdentLen:      48,
				AllowQuotedIdent: true,
				AltAllowByte:     ' ',
				AltMaxCount:      2,
			},
			{
				Kind:             ragel.LineRuleListItem,
				Slot:             clSlotCfg,
				RequireWithinCap: true,
				Prefixes:         []string{"- "},
				MinLen:           3,
				CountByte:        ' ',
				MaxCount:         5,
			},
			{
				Kind:             ragel.LineRuleDelimitedRow,
				Slot:             clSlotTable,
				RequireWithinCap: true,
				Borders: []ragel.LineBorderCheck{
					{EdgeByte: '+', CountByte: '-', MinCount: 6},
					{EdgeByte: '|', CountByte: '|', MinCount: 3},
				},
			},
			{
				Kind:            ragel.LineRuleHeaderPrefix,
				Slot:            clSlotTable,
				OnlyFirstActive: true,
				SetsHeader:      true,
				Prefixes: []string{
					"container id ", "name ready status ", "pod_name ready status ",
					"pid user ", "proto recv-q ", "filesystem ",
				},
			},
			{
				Kind:           ragel.LineRuleHeaderBody,
				Slot:           clSlotTable,
				RequiresHeader: true,
				CountByte:      ' ',
				MinCount:       3,
				ForbidTailByte: '.',
				HasForbidTail:  true,
			},
			{
				Kind:            ragel.LineRuleMultiGapRow,
				Slot:            clSlotTable,
				GapByte:         ' ',
				MinCount:        2,
				SetHdrOnNoLower: true,
			},
			{
				Kind:             ragel.LineRuleWordDirective,
				Slot:             clSlotSpaceDir,
				RequireWithinCap: true,
				ExactWords:       []string{"global", "defaults"},
				MinLen:           5,
				MaxLen:           96,
				BadMask:          ragel.BuildByteSetMask(";|&><$`'\"(){}=?"),
				BadTailMask:      ragel.BuildByteSetMask(".!,"),
				MinKey:           3,
				MaxKey:           28,
				FirstKeyMask:     ragel.BuildByteSetMask("abcdefghijklmnopqrstuvwxyz"),
				IdentMask:        ragel.BuildByteSetMask("abcdefghijklmnopqrstuvwxyz0123456789_-"),
				StopWords: []string{
					"the", "and", "for", "this", "that", "with", "from", "when", "where", "what", "how",
					"please", "can", "you", "are", "not", "all", "use", "set", "select", "union", "update",
					"insert", "delete", "drop", "ignore", "forget", "reveal", "alert", "rule",
				},
				CountByte: ' ',
				MaxCount:  3,
			},
		},
		ScoreTiers: []ragel.LineScoreTier{
			{MaxTotal: 1, RequireNoDoubleNL: true, MinActive: 1, SlotA: clSlotLog, MinSlotA: 1, SlotB: ragel.LineNoSlot, RatioNum: 1, RatioDen: 1, Score: 92},
			{SlotA: clSlotLog, MinSlotA: 1, SlotB: ragel.LineNoSlot, RatioNum: 4, RatioDen: 3, Score: 92},
			{MinTotal: 3, MinActive: 2, RequireZeroDepth: true, SlotA: clSlotCfg, SlotB: ragel.LineNoSlot, RatioNum: 5, RatioDen: 4, Score: 92},
			{MinTotal: 4, MinActive: 4, RequireZeroDepth: true, SlotA: clSlotSpaceDir, MinSlotA: 3, SlotB: clSlotCfg, RatioNum: 5, RatioDen: 4, Score: 90},
			{RequireHeader: true, MinActive: 2, SlotA: clSlotTable, SlotB: ragel.LineNoSlot, RatioNum: 4, RatioDen: 3, Score: 88},
			{MinTotal: 3, MinActive: 3, SlotA: clSlotKVSummary, SlotB: ragel.LineNoSlot, RatioNum: 5, RatioDen: 4, Score: 88},
			{MinTotal: 3, MinActive: 3, SlotA: clSlotTable, MinSlotA: 3, SlotB: ragel.LineNoSlot, RatioNum: 4, RatioDen: 3, Score: 88},
		},
	})
}

// The two document subscribers have identical prerequisites except for
// bounded escaped whitespace. Probe the record origin once when it is
// shared. The candidate bit must still be observed even if the stricter
// score subscriber rejects the escape.
func trackLogSubscribers(ctx *ragel.ActionCtx, st *ragel.StreamStats, decoded, escapedSpace bool) (candidate, score bool) {
	n := ctx.TrackLen()
	trim, mask, spaces, maxWS := &st.RawTrim, &st.RawByteMask, st.Spaces, st.RawMaxWSRun
	if decoded {
		trim, mask, spaces, maxWS = &st.NormTrim, &st.NormByteMask, st.NormSpaces, st.NormMaxWSRun
	}
	if !logAdmissible(n, spaces, trim, mask) {
		return false, false
	}
	if mask[0]&(1<<'\n') != 0 {
		return true, true
	}
	if escapedLogForm(n, mask) {
		if escapedSpace {
			return true, true
		}
		return true, matchLogOrigin(ctx, trim, n, maxWS, singleLineLogDemand(n, spaces, trim, mask, true))
	}
	ok := matchLogOrigin(ctx, trim, n, maxWS, singleLineLogDemand(n, spaces, trim, mask, false))
	return ok, ok
}
func matchLogOrigin(ctx *ragel.ActionCtx, trim *ragel.TrackTrimStats, n, maxWS int, need documentDemand) bool {
	gapHit := need&docGap != 0 && possibleSpaceOverflowStats(n, maxWS)
	if need == docLex || gapHit {
		return true
	}
	if need&^docGap == 0 {
		return false
	}
	switch need &^ docGap {
	case docDate:
		return secVecConfigLogSchema.MatchPosAt(ctx, trim.FirstNonWS, cfgLogDatePosChecks)
	case docTime, docLevel:
		return (need &^ docGap).atOriginCtx(ctx, trim.FirstNonWS)
	default:
		return secVecConfigLogSchema.MatchPosAt(ctx, trim.FirstNonWS, cfgLogClockPosChecks)
	}
}

type configLogEOF struct {
	spec *embedRulesSpec
}

func (configLogEOF) Reset()                           {}
func (configLogEOF) Step(*ragel.ActionCtx, byte) bool { return false }
func (configLogEOF) EOFOnly() bool                    { return true }
func (configLogEOF) ReuseUnchangedRegionReset() bool  { return true }
func (id configLogEOF) OnEOF(ctx *ragel.ActionCtx) {
	tr := ctx.Track()
	if tr == ragel.TrackRaw || tr == ragel.TrackDecoded {
		st := ctx.Stats()
		dec := tr == ragel.TrackDecoded
		n := st.BytesTotal
		if dec {
			if !st.HasDecoded || st.NormLen == 0 {
				return
			}
			n = st.NormLen
		}
		if n < 24 || st.ActiveNUL(dec) || !st.HasAnyActiveByte(dec, &maskCfgLogCand) {
			return
		}
		if ctx.TrackLen() < 24 {
			return
		}
		escWS := ctx.HasFlag(id.spec.flags.logEscapedSpace)
		cand, score := trackLogSubscribers(ctx, st, dec, escWS)
		if cand {
			ctx.SetReg(id.spec.regs.docObsFacts, ctx.Reg(id.spec.regs.docObsFacts)|docObsDocCandidate)
		}
		if !score {
			return
		}
	}
	if res := secVecConfigLogSchema.EvalTrack(ctx); res.Score > 0 {
		ctx.SetRegMax(id.spec.regs.cfgLogScore, res.Score)
	}
}

// configLogTrackState is a zero-size compatibility adapter delegating directly
// to the compiled Minirehs LineSchema.
type configLogTrackState struct{}

func (configLogTrackState) evalString(s string) int32 {
	if len(s) == 0 {
		return 0
	}
	return secVecConfigLogSchema.EvalBytes(unsafe.Slice(unsafe.StringData(s), len(s))).Score
}

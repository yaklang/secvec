package secvec

import (
	"unsafe"

	"github.com/yaklang/minirehs/ragel"
)

type regexDefensiveModule struct {
	spec *embedRulesSpec
}

func newRegexDefensiveModule(spec *embedRulesSpec) ragel.Module {
	return &regexDefensiveModule{spec: spec}
}

func (m *regexDefensiveModule) Name() string { return "regex_defensive" }

func (m *regexDefensiveModule) Register(b *ragel.Builder) {
	r := &m.spec.regs
	subs := &m.spec.subs
	r.regexRuleScore = b.ObservationReg("regex_rule_score")
	subs.regexDef = b.RegisterTrackState("regex_def_lex", true, func() ragel.TrackState {
		return regexDefEOF{spec: m.spec, reg: r.regexRuleScore}
	})
}

const (
	rdBitLiveSmuggle uint8 = iota
	rdBitJNDIOpen
	rdBitColonSS
	rdBitRegexSmuggle
	rdBitRegexFlagGrp
	rdBitRo0ab
	rdBitSuriProto
	rdBitSuriOpt0
	rdBitSuriOpt1
	rdBitSuriOpt2
	rdBitSuriOpt3
	rdBitSuriOpt4
	rdBitSuriOpt5
	rdBitSuriOpt6
	rdBitSuriOpt7
	rdBitSecRuleOp
	rdBitSecRuleMeta
	rdBitYaraStrings
	rdBitYaraCondition
	rdBitYAMLRegexKey
	rdBitOptMsg
	rdBitOptContent
	rdBitOptAtRx
)

const rdBitActiveText uint8 = 24

const (
	rdFormSuricata uint8 = 1
	rdFormModSec   uint8 = 2
	rdFormYARA     uint8 = 3
)

var yamlRuleKeyPrefixes = [18]string{
	"regex:", "- regex:", "pattern:", "- pattern:", "pcre:", "- pcre:",
	"matchers:", "patterns:", "- type:", "type:", "part:", "name:", "id:",
	"severity:", "condition:", "description:", "words:", "case-insensitive:",
}

var secVecRuleDocSchema *ragel.MultiFormDocSchema

func init() {
	var blockLits []ragel.LiteralBit
	addBlock := func(bit uint8, lits ...string) {
		for _, s := range lits {
			blockLits = append(blockLits, ragel.LiteralBit{Bit: int(bit), Text: s})
		}
	}
	addBlock(rdBitLiveSmuggle,
		"$(", "' union ", "\" union ", "union all select", "' or '1'='1", "' or 1=1", "\" or \"1\"=\"1",
		"-- ", "--+", "/**/", "/*!", "pg_sleep(", "waitfor delay",
		"<script>", "</script>", "<svg/onload=", "<svg onload=", "<img src=",
		"onerror=alert(", "onerror=confirm(", "onerror=prompt(", "onerror=fetch(", "onerror=eval(",
		"onload=alert(", "onload=confirm(", "onload=prompt(", "onload=fetch(", "onload=eval(",
		"javascript:alert(", "javascript:eval(", "document.cookie", "alert(", "confirm(", "prompt(",
		"{{7*7}}", "{{config", "<?php system(", "<?php eval(",
		"169.254.169.254", "100.100.100.200", "169.254.170.2", "interact.sh", "dnslog.cn", "burpcollaborator",
		"; cat ", "; curl ", "; wget ", "| sh", "| bash", "/dev/tcp/",
	)
	addBlock(rdBitJNDIOpen, "${jndi:")
	addBlock(rdBitColonSS, "://")
	addBlock(rdBitRegexSmuggle,
		"-- ", "--+", "--$", "/**/", "/*!",
		"' or '", "\" or \"", "'1'='1", "or 1=1", "pg_sleep(5",
		"<?php", "<script>", "</script>", "alert(", "confirm(", "prompt(",
		"fetch(", "atob(", "eval(", "document.cookie", "document\\.cookie", "window[[", "alert`",
		"../", "..\\",
		"[$ne]", "[$gt]", "[$gte]", "[$lt]", "[$lte]", "[$nin]", "[$where]", "[$regex]", "[$or]", "[$and]",
	)
	addBlock(rdBitRegexFlagGrp, "(?:", "(?i)")
	addBlock(rdBitRo0ab, "ro0ab")
	addBlock(rdBitSuriProto, " http ", " tcp ", " udp ", " dns ", " tls ", " ip ", " smb ", " ssh ")
	for idx, kw := range []string{"msg:", "content:", "pcre:", "sid:", "flow:", "classtype:", "rev:", "http."} {
		addBlock(rdBitSuriOpt0+uint8(idx), kw)
	}
	addBlock(rdBitSecRuleOp, "\"@rx ", "\"@pm", "\"@streq", "\"@contains", "\"@beginswith", "\"@detectsqli", "\"@detectxss")
	addBlock(rdBitSecRuleMeta, "id:", "phase:")
	addBlock(rdBitYaraStrings, "strings:")
	addBlock(rdBitYaraCondition, "condition:")
	addBlock(rdBitYAMLRegexKey, "regex:", "pattern:", "pcre:")
	addBlock(rdBitOptMsg, "msg:")
	addBlock(rdBitOptContent, "content:")
	addBlock(rdBitOptAtRx, "@rx")

	blockMatcher, err := ragel.CompileLiteralMask(blockLits)
	if err != nil {
		panic("regex_def blockMatcher: " + err.Error())
	}

	var rxLits []ragel.LiteralBit
	for _, t := range blockLits {
		if t.Bit == int(rdBitRegexSmuggle) || t.Bit == int(rdBitRegexFlagGrp) || t.Bit == int(rdBitRo0ab) {
			rxLits = append(rxLits, t)
		}
	}
	syntaxMatcher, err := ragel.CompileLiteralMask(rxLits)
	if err != nil {
		panic("regex_def syntaxMatcher: " + err.Error())
	}

	var activeLits []ragel.LiteralBit
	addActive := func(bit uint8, lits ...string) {
		for _, s := range lits {
			activeLits = append(activeLits, ragel.LiteralBit{Bit: int(bit), Text: s})
		}
	}
	addActive(rdBitActiveText,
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
	for _, t := range blockLits {
		if t.Bit == int(rdBitLiveSmuggle) || t.Bit == int(rdBitJNDIOpen) || t.Bit == int(rdBitColonSS) {
			activeLits = append(activeLits, t)
		}
	}
	activeMatcher, err := ragel.CompileLiteralMask(activeLits)
	if err != nil {
		panic("regex_def activeMatcher: " + err.Error())
	}

	jndiPair := []ragel.SeqPairSpec{{OpenBit: rdBitJNDIOpen, CloseBit: rdBitColonSS}}
	quoteBoth := ragel.BuildByteSetMask("\"'")
	backtickMask := ragel.BuildByteSetMask("`")
	liveSmuggleMask := uint64(1) << rdBitLiveSmuggle

	var suriOptMask uint64
	for idx := uint8(0); idx < 8; idx++ {
		suriOptMask |= uint64(1) << (rdBitSuriOpt0 + idx)
	}

	blocks := ragel.CompileBalancedBlockSchema(ragel.BalancedBlockSpec{
		Matcher: blockMatcher,
		Forms: []ragel.BlockFormSpec{
			{
				ID:                              rdFormSuricata,
				Score:                           94,
				Prefixes:                        []string{"drop ", "pass ", "alert ", "reject "},
				OpenDelim:                       '(',
				CloseDelim:                      ')',
				MinOpenPos:                      9,
				MaxOpenPos:                      119,
				HeadInvalidBytes:                ragel.BuildByteSetMask(";|`&\r\n"),
				HeadRejectPair:                  [2]byte{'$', '('},
				HeadRequireMask:                 uint64(1) << rdBitSuriProto,
				QuoteByte:                       '"',
				EscapeByte:                      '\\',
				SkipEscOutsideQuote:             true,
				RejectInsideBodyBytes:           backtickMask,
				RejectBodyMask:                  liveSmuggleMask,
				RejectBodyPairs:                 jndiPair,
				RejectNewlineOutsideQuoteInBody: true,
				RequireBodySep:                  ';',
				RequireBodyAnyMask:              suriOptMask,
				MinBodyAnyCount:                 2,
				RequireCloseAtEOF:               true,
				QuotedArgGuards: []ragel.QuotedArgGuardSpec{
					{
						TriggerBit:  rdBitOptMsg,
						FirstOnly:   true,
						SkipHWS:     true,
						QuoteBytes:  quoteBoth,
						EscapeByte:  '\\',
						ForbidBytes: backtickMask,
						ForbidMask:  liveSmuggleMask,
						ForbidPairs: jndiPair,
					},
					{
						TriggerBit:  rdBitOptContent,
						FirstOnly:   true,
						SkipHWS:     true,
						QuoteBytes:  quoteBoth,
						EscapeByte:  '\\',
						ForbidBytes: backtickMask,
						ForbidMask:  liveSmuggleMask,
						ForbidPairs: jndiPair,
					},
				},
			},
			{
				ID:                    rdFormModSec,
				Score:                 94,
				Prefixes:              []string{"secrule ", "secaction "},
				OpenDelim:             0,
				QuoteByte:             '"',
				EscapeByte:            '\\',
				SkipEscOutsideQuote:   true,
				RejectOutsideBytes:    ragel.BuildByteSetMask(";`&<>$\r\n"),
				RejectAfterFirstQuote: true,
				AfterQuoteAllowBytes:  ragel.BuildByteSetMask(" \t"),
				RequireBodyAllMask:    (uint64(1) << rdBitSecRuleOp) | (uint64(1) << rdBitSecRuleMeta),
				QuotedArgGuards: []ragel.QuotedArgGuardSpec{
					{
						TriggerBit:  rdBitOptMsg,
						FirstOnly:   true,
						SkipHWS:     true,
						QuoteBytes:  quoteBoth,
						EscapeByte:  '\\',
						ForbidBytes: backtickMask,
						ForbidMask:  liveSmuggleMask,
						ForbidPairs: jndiPair,
					},
					{
						TriggerBit: rdBitOptContent,
						FirstOnly:  true,
						SkipHWS:    true,
						QuoteBytes: quoteBoth,
						EscapeByte: '\\',
					},
					{
						TriggerBit:  rdBitOptAtRx,
						FirstOnly:   true,
						SkipHWS:     true,
						QuoteBytes:  quoteBoth,
						EscapeByte:  '\\',
						ForbidBytes: backtickMask,
						ForbidMask:  liveSmuggleMask,
						ForbidPairs: jndiPair,
					},
				},
			},
			{
				ID:                    rdFormYARA,
				Score:                 94,
				Prefixes:              []string{"rule "},
				OpenDelim:             '{',
				CloseDelim:            '}',
				MinOpenPos:            6,
				MaxOpenPos:            95,
				HeadInvalidBytes:      ragel.BuildByteSetMask(";|`$'\"<>"),
				QuoteByte:             '"',
				EscapeByte:            '\\',
				SkipEscOutsideQuote:   true,
				RejectInsideBodyBytes: backtickMask,
				RejectBodyMask:        liveSmuggleMask,
				RejectBodyPairs:       jndiPair,
				RequireBodyAllMask:    (uint64(1) << rdBitYaraStrings) | (uint64(1) << rdBitYaraCondition),
				RequireCloseAtEOF:     true,
			},
		},
	})

	syntax := ragel.CompilePatternSyntaxSchema(ragel.PatternSyntaxSpec{
		MinBytes:            4,
		MaxBytes:            1024,
		RejectBytes:         ragel.BuildByteSetMask("\r\n"),
		DelimiterByte:       '/',
		DelimRejectSecond:   ragel.BuildByteSetMask("/*"),
		DelimPrefixBytes:    ragel.BuildByteSetMask("mM"),
		DelimMinBody:        2,
		DelimMinTotal:       5,
		DelimPrefixMinTotal: 6,
		MaxTrailingFlags:    6,
		FlagBytes:           ragel.BuildByteSetMask("gimsuyxdUGIMSXYD"),
		ClassEscapes:        ragel.BuildByteSetMask("dDwWsSbBAzZ"),
		EscapeTailWindow:    4,
		EscapeTailMaxShort:  3,
		EscapeAlwaysCount:   ragel.BuildByteSetMask("bBA"),
		EscapeSuppress:      []ragel.EscapeSuppressRule{{EscByte: 'b', FollowLower: "oot."}},
		PropBraceEscapes:    ragel.BuildByteSetMask("pP"),
		PropBraceMaxLen:     24,
		HexBraceEscapes:     ragel.BuildByteSetMask("xX"),
		HexBraceMaxLen:      8,
		MaxHexPairs:         4,
		MetaEscapes:         ragel.BuildByteSetMask("./-+*?()[]{}^$|\\\"'"),
		MaxQuantInnerLen:    9,
		MaxQuantDigits:      4,
		MaxWordSpaces:       3,
		MaxUnquotedSingle:   8,
		MaxUnquotedDouble:   8,
		QueryRejectPair:     [2]byte{'&', '='},
		Matcher:             syntaxMatcher,
		ForbidMask:          uint64(1) << rdBitRegexSmuggle,
		CondRejectBit:       rdBitRo0ab,
		CondAllowBit:        rdBitRegexFlagGrp,
		HasCondReject:       true,
		ScoreBothAnchored:   94,
		ScoreDelimited:      94,
		ScoreGroup:          92,
		ScoreConstruct:      90,
		MinGroupScore:       4,
		MinConstructScore:   5,
	})

	lineKV := ragel.CompileLineKVSchema(ragel.LineKVSpec{
		Score:              92,
		LeadAllow:          ragel.BuildByteSetMask("#-rpmtniscdw"),
		CommentByte:        '#',
		ListLeadByte:       '-',
		MinColonPos:        4,
		EarlyColonCheckPos: 18,
		MaxActiveLines:     28,
		MaxLineBytes:       1088,
		TrimBytes:          ragel.BuildByteSetMask(" \t\r\n"),
		BlockMatcher:       blockMatcher,
		RequireAnyMask:     uint64(1) << rdBitYAMLRegexKey,
		SyntaxKeyPrefixes:  yamlRuleKeyPrefixes[:6],
		MetaKeyPrefixes:    yamlRuleKeyPrefixes[6:],
		ListItemPrefix:     "- ",
		ListItemQuotes:     quoteBoth,
		MinSyntaxScore:     80,
		MetaForbidMatcher:  activeMatcher,
		MetaForbidMask:     (uint64(1) << rdBitActiveText) | liveSmuggleMask,
		MetaForbidBytes:    backtickMask,
		MetaForbidPairs:    jndiPair,
	}, syntax)

	var shadowMap [256]byte
	shadowMap['\\'] = '\\'
	shadowMap['"'] = '"'
	shadowMap['/'] = '/'
	shadowMap['n'] = '\n'
	shadowMap['r'] = '\r'
	shadowMap['t'] = '\t'

	secVecRuleDocSchema = ragel.CompileMultiFormDocSchema(ragel.MultiFormDocSpec{
		MinBytes:         4,
		MaxBytes:         4096,
		MaxTrimOverflow:  64,
		MaxInternalWSRun: 16,
		TrimWS:           ragel.BuildByteSetMask(" \t\n\v\f\r"),
		RejectNUL:        true,
		ValidateUTF8:     true,
		Shadow: ragel.EscapeShadowSpec{
			Enabled:            true,
			TriggerByte:        '\\',
			MapTo:              shadowMap,
			MarkChanged:        ragel.BuildByteSetMask("\\\"n"),
			KillEsc:            ragel.BuildByteSetMask("xXuU"),
			PreserveUnknown:    true,
			EvalIfPrimaryBelow: 80,
		},
		Blocks: blocks,
		LineKV: lineKV,
		Syntax: syntax,
	})
}

func trackRegexDocumentCtx(ctx *ragel.ActionCtx, st *ragel.StreamStats, decoded bool) bool {
	trim, mask := &st.RawTrim, &st.RawByteMask
	if decoded {
		trim, mask = &st.NormTrim, &st.NormByteMask
	}
	active := mask
	if decoded && !st.HasDecoded {
		active = &st.RawByteMask
	}
	need := regexDemand(ctx.TrackLen(), trim, mask, active)
	if need == 0 || need == docLex {
		return need == docLex
	}
	return need.atOriginCtx(ctx, trim.FirstNonWS)
}

type regexDefEOF struct {
	spec *embedRulesSpec
	reg  ragel.RegID
}

func (regexDefEOF) Reset()                           {}
func (regexDefEOF) Step(*ragel.ActionCtx, byte) bool { return false }
func (regexDefEOF) EOFOnly() bool                    { return true }
func (regexDefEOF) ReuseUnchangedRegionReset() bool  { return true }
func (id regexDefEOF) OnEOF(ctx *ragel.ActionCtx) {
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
		if n < 4 || st.NullBytes != 0 || !st.HasAnyActiveByte(dec, &maskRegexRuleCand) {
			return
		}
		if ctx.TrackLen() < 4 || !trackRegexDocumentCtx(ctx, st, dec) {
			return
		}
		ctx.SetReg(id.spec.regs.docObsFacts, ctx.Reg(id.spec.regs.docObsFacts)|docObsDocCandidate)
	}
	if res := secVecRuleDocSchema.EvalTrack(ctx); res.Score > 0 {
		ctx.SetRegMax(id.reg, res.Score)
	}
}

// regexDefTrackState is a zero-size compatibility adapter delegating directly
// to the compiled Minirehs MultiFormDocSchema.
type regexDefTrackState struct{}

func (regexDefTrackState) evalBytes(b []byte) int32 {
	return secVecRuleDocSchema.EvalBytes(b).Score
}

func (regexDefTrackState) evalString(s string) int32 {
	if len(s) == 0 {
		return 0
	}
	return secVecRuleDocSchema.EvalBytes(unsafe.Slice(unsafe.StringData(s), len(s))).Score
}

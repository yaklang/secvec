package secvec

import (
	"math/bits"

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
	rdBitLiveSmuggle = iota
	rdBitJNDIOpen
	rdBitColonSS
	rdBitRegexSmuggle
	rdBitRegexFlagGrp
	rdBitRo0ab
	rdBitActiveText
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

var regexDefAC *miniMaskAC

func init() {
	var pats []miniMaskACPat
	add := func(bit int, lits ...string) {
		for _, s := range lits {
			pats = append(pats, miniMaskACPat{bit, s})
		}
	}
	add(rdBitLiveSmuggle,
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
	add(rdBitJNDIOpen, "${jndi:")
	add(rdBitColonSS, "://")
	add(rdBitRegexSmuggle,
		"-- ", "--+", "--$", "/**/", "/*!",
		"' or '", "\" or \"", "'1'='1", "or 1=1", "pg_sleep(5",
		"<?php", "<script>", "</script>", "alert(", "confirm(", "prompt(",
		"fetch(", "atob(", "eval(", "document.cookie", "document\\.cookie", "window[[", "alert`",
		"../", "..\\",
		"[$ne]", "[$gt]", "[$gte]", "[$lt]", "[$lte]", "[$nin]", "[$where]", "[$regex]", "[$or]", "[$and]",
	)
	add(rdBitRegexFlagGrp, "(?:", "(?i)")
	add(rdBitRo0ab, "ro0ab")
	add(rdBitActiveText,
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
	add(rdBitSuriProto, " http ", " tcp ", " udp ", " dns ", " tls ", " ip ", " smb ", " ssh ")
	for idx, kw := range []string{"msg:", "content:", "pcre:", "sid:", "flow:", "classtype:", "rev:", "http."} {
		add(rdBitSuriOpt0+idx, kw)
	}
	add(rdBitSecRuleOp, "\"@rx ", "\"@pm", "\"@streq", "\"@contains", "\"@beginswith", "\"@detectsqli", "\"@detectxss")
	add(rdBitSecRuleMeta, "id:", "phase:")
	add(rdBitYaraStrings, "strings:")
	add(rdBitYaraCondition, "condition:")
	add(rdBitYAMLRegexKey, "regex:", "pattern:", "pcre:")
	add(rdBitOptMsg, "msg:")
	add(rdBitOptContent, "content:")
	add(rdBitOptAtRx, "@rx")

	regexDefAC = newMiniMaskAC(pats)

	var rxPats []miniMaskACPat
	for _, p := range pats {
		if p.bit == rdBitRegexSmuggle || p.bit == rdBitRegexFlagGrp || p.bit == rdBitRo0ab {
			rxPats = append(rxPats, p)
		}
	}
	standaloneRegexAC = newMiniMaskAC(rxPats)
}

var standaloneRegexAC *miniMaskAC

func isRegexFlagByte(b byte) bool {
	switch b {
	case 'g', 'i', 'm', 's', 'u', 'y', 'x', 'd', 'U',
		'G', 'I', 'M', 'S', 'Y', 'X', 'D':
		return true
	default:
		return false
	}
}

// This observer has no per-byte state. Keep its large lexer buffers
// local to EOF so disabled tracks and dormant lanes need no storage.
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
		data := ctx.TrackBytes()
		if len(data) < 4 || !trackRegexDocument(ctx.Scratch(), st, dec, data) {
			return
		}
		ctx.SetReg(id.spec.regs.docObsFacts, ctx.Reg(id.spec.regs.docObsFacts)|docObsDocCandidate)
	}
	evalRegexDefEOF(ctx, id.reg)
}

//go:noinline
func evalRegexDefEOF(ctx *ragel.ActionCtx, reg ragel.RegID) {
	var evaluator regexDefTrackState
	if score := evaluator.evalBytes(ctx.TrackBytes()); score > 0 {
		ctx.SetRegMax(reg, score)
	}
}

type regexDefTrackState struct {
	dead bool

	rawN      int
	sawHigh   bool
	utf8State uint8

	rawLexer   regexDefCoreLexer
	unescLive  bool
	escPend    bool
	hasJSONEsc bool
	unescLexer regexDefCoreLexer
}

func (rs *regexDefTrackState) Reset() {
	rs.dead = false
	rs.rawN = 0
	rs.sawHigh = false
	rs.utf8State = 0
	rs.rawLexer.reset()
	rs.unescLive = false
	rs.escPend = false
	rs.hasJSONEsc = false
}

func (rs *regexDefTrackState) stepByte(b byte) bool {
	if rs.dead {
		return false
	}
	if b == 0 {
		rs.dead = true
		return false
	}
	rs.rawN++
	if b >= 0x80 || rs.utf8State != 0 {
		rs.sawHigh = true
		rs.utf8State = stepUTF8StateRune(rs.utf8State, b)
	}
	if rs.rawN > 4096+64 && rs.rawLexer.trimLen() > 4096 {
		rs.dead = true
		return false
	}

	if !rs.unescLive && b == '\\' {
		rs.unescLive = true
		rs.unescLexer = rs.rawLexer
		rs.escPend = true
		rs.rawLexer.step(b)
		if rs.rawLexer.allDead && rs.unescLexer.allDead {
			rs.dead = true
			return false
		}
		return true
	}

	rs.rawLexer.step(b)

	if rs.unescLive && !rs.unescLexer.allDead {
		if rs.escPend {
			rs.escPend = false
			switch b {
			case '\\', '"', '/':
				if b == '\\' || b == '"' {
					rs.hasJSONEsc = true
				}
				rs.unescLexer.step(b)
			case 'n':
				rs.hasJSONEsc = true
				rs.unescLexer.step('\n')
			case 'r':
				rs.unescLexer.step('\r')
			case 't':
				rs.unescLexer.step('\t')
			case 'x', 'X', 'u', 'U':
				rs.unescLexer.allDead = true
			default:
				rs.unescLexer.step('\\')
				rs.unescLexer.step(b)
			}
		} else if b == '\\' {
			rs.escPend = true
		} else {
			rs.unescLexer.step(b)
		}
	}

	if rs.rawLexer.allDead && (!rs.unescLive || rs.unescLexer.allDead) {
		rs.dead = true
		return false
	}
	return true
}

func (rs *regexDefTrackState) finishScore() int32 {
	if rs.dead || (rs.sawHigh && rs.utf8State != 0) {
		return 0
	}
	sc := rs.rawLexer.eval()
	if rs.unescLive && rs.hasJSONEsc && sc < 80 {
		if rs.escPend {
			rs.unescLexer.step('\\')
		}
		if usc := rs.unescLexer.eval(); usc > sc {
			sc = usc
		}
	}
	return sc
}

func (rs *regexDefTrackState) evalBytes(buf []byte) int32 {
	if len(buf) < 4 {
		return 0
	}
	rs.Reset()
	for i := 0; i < len(buf); i++ {
		if !rs.stepByte(buf[i]) {
			return 0
		}
	}
	return rs.finishScore()
}

func (rs *regexDefTrackState) evalString(s string) int32 {
	if len(s) < 4 {
		return 0
	}
	rs.Reset()
	for i := 0; i < len(s); i++ {
		if !rs.stepByte(s[i]) {
			return 0
		}
	}
	return rs.finishScore()
}

func stepUTF8StateRune(state, b byte) byte {
	if b < 0x80 {
		if state != 0 {
			return 0xff
		}
		return 0
	}
	if state == 0xff {
		return 0xff
	}
	if state == 0 {
		if b >= 0xc2 && b <= 0xdf {
			return 1
		}
		if b >= 0xe0 && b <= 0xef {
			if b == 0xe0 {
				return 0x2a
			}
			if b == 0xed {
				return 0x2b
			}
			return 2
		}
		if b >= 0xf0 && b <= 0xf4 {
			if b == 0xf0 {
				return 0x3a
			}
			if b == 0xf4 {
				return 0x3b
			}
			return 3
		}
		return 0xff
	}
	switch state {
	case 1, 2, 3:
		if b >= 0x80 && b <= 0xbf {
			if state == 1 {
				return 0
			}
			return state - 1
		}
	case 0x2a:
		if b >= 0xa0 && b <= 0xbf {
			return 1
		}
	case 0x2b:
		if b >= 0x80 && b <= 0x9f {
			return 1
		}
	case 0x3a:
		if b >= 0x90 && b <= 0xbf {
			return 2
		}
	case 0x3b:
		if b >= 0x80 && b <= 0x8f {
			return 2
		}
	}
	return 0xff
}

// ==================== Streaming Core Multi-Branch Regex & Defensive Lexer ====================

type regexDefCoreLexer struct {
	leadDone     bool
	n            int
	lastByte     byte
	pendWS       [16]byte
	pendWSCnt    int
	pendOverflow bool

	allDead bool
	headBuf [16]byte

	acState  uint16
	jndiOpen bool
	jndiLive bool

	msgSeen      bool
	msgValDone   bool
	contentSeen  bool
	contentDone  bool
	rxSeen       bool
	rxDone       bool
	optCapKind   uint8
	optWhich     uint8
	optQuoteCh   byte
	optEsc       bool
	optACState   uint16
	optJNDIOpen  bool
	optHasTick   bool
	optSmuggled  bool
	msgSmuggled  bool
	contSmuggled bool
	rxSmuggled   bool

	suriDead       bool
	suriHasPfx     bool
	suriOpenP      int
	suriProto      bool
	suriBodyTick   bool
	suriBodySemi   bool
	suriBodySmug   bool
	suriOptMask    uint8
	suriPDepth     int
	suriInQ        bool
	suriEsc        bool
	suriClosedLast bool
	suriPrevDollar bool

	secDead    bool
	secHasPfx  bool
	secHasOp   bool
	secHasMeta bool
	secInQ     bool
	secSeenQ   bool
	secEsc     bool
	secBadOut  bool

	yaraDead       bool
	yaraHasPfx     bool
	yaraOpenB      int
	yaraStrings    bool
	yaraCond       bool
	yaraSmuggled   bool
	yaraTick       bool
	yaraDepth      int
	yaraInQ        bool
	yaraEsc        bool
	yaraClosedLast bool

	yamlDead        bool
	yamlColonPos    int
	yamlHasRegexKey bool
	yamlActiveLines int
	yamlValidLines  int
	yamlRegexHits   int
	yamlCurLineLen  int
	yamlLineBuf     [1088]byte

	rxOnlyMode bool
	rxLexer    standaloneRegexLexer
}

func (l *regexDefCoreLexer) reset() {
	l.leadDone = false
	l.n = 0
	l.lastByte = 0
	l.pendWSCnt = 0
	l.pendOverflow = false
	l.allDead = false
	l.acState = 0
	l.jndiOpen = false
	l.jndiLive = false
	l.msgSeen = false
	l.msgValDone = false
	l.contentSeen = false
	l.contentDone = false
	l.rxSeen = false
	l.rxDone = false
	l.optCapKind = 0
	l.optWhich = 0
	l.optQuoteCh = 0
	l.optEsc = false
	l.optACState = 0
	l.optJNDIOpen = false
	l.optHasTick = false
	l.optSmuggled = false
	l.msgSmuggled = false
	l.contSmuggled = false
	l.rxSmuggled = false
	l.suriDead = false
	l.suriHasPfx = false
	l.suriOpenP = -1
	l.suriProto = false
	l.suriBodyTick = false
	l.suriBodySemi = false
	l.suriBodySmug = false
	l.suriOptMask = 0
	l.suriPDepth = 0
	l.suriInQ = false
	l.suriEsc = false
	l.suriClosedLast = false
	l.suriPrevDollar = false
	l.secDead = false
	l.secHasPfx = false
	l.secHasOp = false
	l.secHasMeta = false
	l.secInQ = false
	l.secSeenQ = false
	l.secEsc = false
	l.secBadOut = false
	l.yaraDead = false
	l.yaraHasPfx = false
	l.yaraOpenB = -1
	l.yaraStrings = false
	l.yaraCond = false
	l.yaraSmuggled = false
	l.yaraTick = false
	l.yaraDepth = 0
	l.yaraInQ = false
	l.yaraEsc = false
	l.yaraClosedLast = false
	l.yamlDead = false
	l.yamlColonPos = -1
	l.yamlHasRegexKey = false
	l.yamlActiveLines = 0
	l.yamlValidLines = 0
	l.yamlRegexHits = 0
	l.yamlCurLineLen = 0
	l.rxOnlyMode = false
	l.rxLexer.reset()
}

func (l *regexDefCoreLexer) trimLen() int {
	return l.n
}

func (l *regexDefCoreLexer) step(b byte) {
	if l.allDead {
		return
	}
	if l.n > 4096 {
		l.allDead = true
		return
	}
	isWS := trimWSLUT[b]
	if !l.leadDone {
		if isWS {
			return
		}
		l.leadDone = true
	}
	if isWS {
		if l.pendWSCnt < len(l.pendWS) {
			l.pendWS[l.pendWSCnt] = b
			l.pendWSCnt++
		} else {
			l.pendOverflow = true
		}
		return
	}
	l.pendOverflow = false
	for k := 0; k < l.pendWSCnt; k++ {
		l.stepTrimmed(l.pendWS[k])
		if l.allDead {
			l.pendWSCnt = 0
			return
		}
	}
	l.pendWSCnt = 0
	l.stepTrimmed(b)
}

func (l *regexDefCoreLexer) stepTrimmed(b byte) {
	idx := l.n
	if idx >= 4096 {
		l.allDead = true
		return
	}
	l.n++
	l.lastByte = b

	if idx == 0 {
		lb := asciiLowerLUT[b]
		if lb != 'd' && lb != 'p' && lb != 'a' && lb != 'r' {
			l.suriDead = true
		}
		if lb != 's' {
			l.secDead = true
		}
		if lb != 'r' {
			l.yaraDead = true
		}
		if b != '#' && b != '-' && lb != 'r' && lb != 'p' && lb != 'm' && lb != 't' &&
			lb != 'n' && lb != 'i' && lb != 's' && lb != 'c' && lb != 'd' && lb != 'w' {
			l.yamlDead = true
		}
		if l.suriDead && l.secDead && l.yaraDead && l.yamlDead {
			l.rxOnlyMode = true
		}
	}

	if l.rxOnlyMode {
		var o0 uint64
		l.acState, o0, _ = standaloneRegexAC.step(l.acState, b)
		l.rxLexer.step(idx, b, o0)
		if l.rxLexer.dead {
			l.allDead = true
		}
		return
	}

	if idx < len(l.headBuf) {
		l.headBuf[idx] = asciiLowerLUT[b]
	}

	if idx == 4 {
		if !l.yaraDead {
			if sliceEqualASCII(l.headBuf[:5], "rule ") {
				l.yaraHasPfx = true
			} else {
				l.yaraDead = true
			}
		}
		if !l.suriDead && (sliceEqualASCII(l.headBuf[:5], "drop ") || sliceEqualASCII(l.headBuf[:5], "pass ")) {
			l.suriHasPfx = true
		}
	} else if idx == 5 && !l.suriDead && !l.suriHasPfx {
		if sliceEqualASCII(l.headBuf[:6], "alert ") {
			l.suriHasPfx = true
		}
	} else if idx == 6 && !l.suriDead && !l.suriHasPfx {
		if sliceEqualASCII(l.headBuf[:7], "reject ") {
			l.suriHasPfx = true
		} else {
			l.suriDead = true
		}
	} else if idx == 7 && !l.secDead {
		if sliceEqualASCII(l.headBuf[:8], "secrule ") {
			l.secHasPfx = true
		}
	} else if idx == 9 && !l.secDead && !l.secHasPfx {
		if sliceEqualASCII(l.headBuf[:10], "secaction ") {
			l.secHasPfx = true
		} else {
			l.secDead = true
		}
	}

	var o0 uint64
	l.acState, o0, _ = regexDefAC.step(l.acState, b)
	if (o0 & (1 << rdBitJNDIOpen)) != 0 {
		l.jndiOpen = true
	}
	if l.jndiOpen && (o0&(1<<rdBitColonSS)) != 0 {
		l.jndiLive = true
	}
	if b == ':' && l.yamlColonPos < 0 {
		l.yamlColonPos = idx
	}
	if idx == 18 && !l.yamlDead && l.yamlActiveLines == 0 && l.yamlColonPos < 0 && l.headBuf[0] != '#' && l.headBuf[0] != '-' {
		l.yamlDead = true
	}

	if !l.suriDead || !l.secDead {
		l.stepQuotedOptTracker(b, o0)
	}

	if !l.suriDead {
		l.stepSuri(idx, b, o0)
	}
	if !l.secDead {
		l.stepSec(b, o0)
	}
	if !l.yaraDead {
		l.stepYara(idx, b, o0)
	}
	if !l.yamlDead {
		l.stepYAML(b, o0)
	}
	if !l.rxLexer.dead {
		l.rxLexer.step(idx, b, o0)
	}

	if l.suriDead && l.secDead && l.yaraDead && l.yamlDead && l.rxLexer.dead && idx >= 10 {
		l.allDead = true
	}
}

func (l *regexDefCoreLexer) stepQuotedOptTracker(b byte, o0 uint64) {
	if l.optCapKind == 1 {
		if b == ' ' || b == '\t' {
			return
		}
		if b == '"' || b == '\'' {
			l.optCapKind = 2
			l.optQuoteCh = b
			l.optEsc = false
			l.optACState = 0
			l.optJNDIOpen = false
			l.optHasTick = false
			l.optSmuggled = false
			return
		}
		l.optCapKind = 0
	} else if l.optCapKind == 2 {
		if l.optEsc {
			l.optEsc = false
			l.stepOptAC(b)
			return
		}
		if b == '\\' {
			l.optEsc = true
			l.stepOptAC(b)
			return
		}
		if b == l.optQuoteCh {
			switch l.optWhich {
			case 1:
				l.msgValDone = true
				l.msgSmuggled = l.optSmuggled || l.optHasTick
			case 2:
				l.contentDone = true
				l.contSmuggled = l.optSmuggled || l.optHasTick
			case 3:
				l.rxDone = true
				l.rxSmuggled = l.optSmuggled || l.optHasTick
			}
			l.optCapKind = 0
			return
		}
		l.stepOptAC(b)
		return
	}

	if (o0&(1<<rdBitOptMsg)) != 0 && !l.msgSeen {
		l.msgSeen = true
		l.optCapKind = 1
		l.optWhich = 1
	} else if (o0&(1<<rdBitOptContent)) != 0 && !l.contentSeen {
		l.contentSeen = true
		l.optCapKind = 1
		l.optWhich = 2
	} else if (o0&(1<<rdBitOptAtRx)) != 0 && !l.rxSeen {
		l.rxSeen = true
		l.optCapKind = 1
		l.optWhich = 3
	}
}

func (l *regexDefCoreLexer) stepOptAC(b byte) {
	if b == '`' {
		l.optHasTick = true
	}
	var o0 uint64
	l.optACState, o0, _ = regexDefAC.step(l.optACState, b)
	if (o0 & (1 << rdBitJNDIOpen)) != 0 {
		l.optJNDIOpen = true
	}
	if (o0&(1<<rdBitLiveSmuggle)) != 0 || (l.optJNDIOpen && (o0&(1<<rdBitColonSS)) != 0) {
		l.optSmuggled = true
	}
}

func (l *regexDefCoreLexer) stepSuri(idx int, b byte, o0 uint64) {
	if l.suriOpenP < 0 {
		if b == '(' {
			if idx <= 8 || idx >= 120 || !l.suriProto || l.suriPrevDollar {
				l.suriDead = true
				return
			}
			l.suriOpenP = idx
			l.suriPDepth = 1
			return
		}
		if idx >= 120 || (maskSuriHeadInvalid[b>>6]&(uint64(1)<<(b&63))) != 0 {
			l.suriDead = true
			return
		}
		if l.suriPrevDollar && b == '(' {
			l.suriDead = true
			return
		}
		l.suriPrevDollar = b == '$'
		if (o0 & (1 << rdBitSuriProto)) != 0 {
			l.suriProto = true
		}
		return
	}

	if l.suriClosedLast {
		l.suriDead = true
		return
	}
	if b == '`' {
		l.suriBodyTick = true
	}
	if b == ';' {
		l.suriBodySemi = true
	}
	if (o0&(1<<rdBitLiveSmuggle)) != 0 || l.jndiLive {
		l.suriBodySmug = true
	}
	l.suriOptMask |= uint8((o0 >> rdBitSuriOpt0) & 0xff)

	if l.suriEsc {
		l.suriEsc = false
		return
	}
	if b == '\\' {
		l.suriEsc = true
		return
	}
	if b == '"' {
		l.suriInQ = !l.suriInQ
		return
	}
	if !l.suriInQ {
		if b == '\r' || b == '\n' {
			l.suriDead = true
			return
		}
		if b == '(' {
			l.suriPDepth++
		} else if b == ')' {
			l.suriPDepth--
			if l.suriPDepth <= 0 {
				l.suriClosedLast = true
			}
		}
	}
}

func (l *regexDefCoreLexer) stepSec(b byte, o0 uint64) {
	if (o0 & (1 << rdBitSecRuleOp)) != 0 {
		l.secHasOp = true
	}
	if (o0 & (1 << rdBitSecRuleMeta)) != 0 {
		l.secHasMeta = true
	}
	if l.secEsc {
		l.secEsc = false
		return
	}
	if b == '\\' {
		l.secEsc = true
		return
	}
	if b == '"' {
		l.secInQ = !l.secInQ
		l.secSeenQ = true
		return
	}
	if !l.secInQ {
		if b == ';' || b == '`' || b == '&' || b == '<' || b == '>' || b == '$' || b == '\r' || b == '\n' ||
			(l.secSeenQ && b != ' ' && b != '\t') {
			l.secBadOut = true
		}
	}
}

func (l *regexDefCoreLexer) stepYara(idx int, b byte, o0 uint64) {
	if (o0 & (1 << rdBitYaraStrings)) != 0 {
		l.yaraStrings = true
	}
	if (o0 & (1 << rdBitYaraCondition)) != 0 {
		l.yaraCond = true
	}
	if l.yaraOpenB < 0 {
		if b == '{' {
			if idx <= 5 || idx >= 96 {
				l.yaraDead = true
				return
			}
			l.yaraOpenB = idx
			l.yaraDepth = 1
			return
		}
		if idx >= 96 || (maskYaraHeadInvalid[b>>6]&(uint64(1)<<(b&63))) != 0 {
			l.yaraDead = true
		}
		return
	}
	if l.yaraClosedLast {
		l.yaraDead = true
		return
	}
	if b == '`' {
		l.yaraTick = true
	}
	if (o0&(1<<rdBitLiveSmuggle)) != 0 || l.jndiLive {
		l.yaraSmuggled = true
	}
	if l.yaraEsc {
		l.yaraEsc = false
		return
	}
	if b == '\\' {
		l.yaraEsc = true
		return
	}
	if b == '"' {
		l.yaraInQ = !l.yaraInQ
		return
	}
	if !l.yaraInQ {
		if b == '{' {
			l.yaraDepth++
		} else if b == '}' {
			l.yaraDepth--
			if l.yaraDepth <= 0 {
				l.yaraClosedLast = true
			}
		}
	}
}

func (l *regexDefCoreLexer) stepYAML(b byte, o0 uint64) {
	if (o0 & (1 << rdBitYAMLRegexKey)) != 0 {
		l.yamlHasRegexKey = true
	}
	if b == '\n' {
		l.flushYAMLLine()
		return
	}
	if l.yamlCurLineLen < len(l.yamlLineBuf) {
		l.yamlLineBuf[l.yamlCurLineLen] = b
		l.yamlCurLineLen++
	}
}

var yamlRuleKeyPrefixes = [18]string{
	"regex:", "- regex:", "pattern:", "- pattern:", "pcre:", "- pcre:",
	"matchers:", "patterns:", "- type:", "type:", "part:", "name:", "id:",
	"severity:", "condition:", "description:", "words:", "case-insensitive:",
}

func (l *regexDefCoreLexer) flushYAMLLine() {
	if l.yamlDead {
		l.yamlCurLineLen = 0
		return
	}
	ln := trimASCIISpaceBytes(l.yamlLineBuf[:l.yamlCurLineLen])
	l.yamlCurLineLen = 0
	if len(ln) == 0 || ln[0] == '#' {
		return
	}
	l.yamlActiveLines++
	if l.yamlActiveLines > 28 {
		return
	}
	matchedKey := false
	isRegexKey := false
	for pi, pfx := range yamlRuleKeyPrefixes {
		if sliceHasPrefixASCII(ln, pfx) {
			matchedKey = true
			if pi < 6 {
				isRegexKey = true
			}
			break
		}
	}
	if !matchedKey && len(ln) >= 4 && ln[0] == '-' && ln[1] == ' ' && (ln[2] == '\'' || ln[2] == '"') && ln[len(ln)-1] == ln[2] {
		val := ln[3 : len(ln)-1]
		if evalStandaloneRegexSlice(val) >= 80 {
			matchedKey = true
			l.yamlRegexHits++
		}
	}
	if !matchedKey {
		l.yamlDead = true
		return
	}
	l.yamlValidLines++
	colon := findByte(ln, ':')
	if isRegexKey {
		if colon > 0 && colon+1 < len(ln) {
			val := trimASCIISpaceBytes(ln[colon+1:])
			if len(val) >= 2 && ((val[0] == '\'' && val[len(val)-1] == '\'') || (val[0] == '"' && val[len(val)-1] == '"')) {
				val = val[1 : len(val)-1]
			}
			if len(val) == 0 {
				return
			}
			if evalStandaloneRegexSlice(val) >= 80 {
				l.yamlRegexHits++
			} else {
				l.yamlDead = true
			}
		}
	} else if colon > 0 && colon+1 < len(ln) {
		val := trimASCIISpaceBytes(ln[colon+1:])
		if len(val) > 0 && checkValActiveOrLiveSmuggle(val) {
			l.yamlDead = true
		}
	}
}

func checkValActiveOrLiveSmuggle(val []byte) bool {
	st := uint16(0)
	jndiOpen := false
	for _, b := range val {
		if b == '`' {
			return true
		}
		var o0 uint64
		st, o0, _ = regexDefAC.step(st, b)
		if (o0 & (1 << rdBitJNDIOpen)) != 0 {
			jndiOpen = true
		}
		if (o0&((1<<rdBitActiveText)|(1<<rdBitLiveSmuggle))) != 0 || (jndiOpen && (o0&(1<<rdBitColonSS)) != 0) {
			return true
		}
	}
	return false
}

func (l *regexDefCoreLexer) eval() int32 {
	if l.n < 4 || l.n > 4096 {
		return 0
	}
	if !l.suriDead && l.suriHasPfx && l.lastByte == ')' &&
		l.suriOpenP > 8 && l.suriOpenP < 120 && l.suriProto &&
		l.suriPDepth == 0 && !l.suriInQ && !l.suriEsc && l.suriClosedLast &&
		!l.suriBodyTick && !l.suriBodySmug &&
		!(l.msgValDone && l.msgSmuggled) && !(l.contentDone && l.contSmuggled) &&
		bits.OnesCount8(l.suriOptMask) >= 2 && l.suriBodySemi {
		return 94
	}
	if !l.secDead && l.secHasPfx && l.secHasOp && l.secHasMeta &&
		!l.secInQ && !l.secEsc && !l.secBadOut &&
		!(l.msgValDone && l.msgSmuggled) && !(l.rxDone && l.rxSmuggled) {
		return 94
	}
	if !l.yaraDead && l.yaraHasPfx && l.lastByte == '}' &&
		l.yaraOpenB > 5 && l.yaraOpenB < 96 && l.yaraStrings && l.yaraCond &&
		l.yaraDepth == 0 && !l.yaraInQ && !l.yaraEsc && l.yaraClosedLast &&
		!l.yaraTick && !l.yaraSmuggled {
		return 94
	}
	if !l.yamlDead && l.yamlColonPos >= 4 && l.yamlHasRegexKey {
		l.flushYAMLLine()
		if !l.yamlDead && l.yamlActiveLines >= 1 && l.yamlActiveLines <= 28 &&
			l.yamlValidLines == l.yamlActiveLines && l.yamlRegexHits >= 1 {
			return 92
		}
	}
	return l.rxLexer.eval(l.n)
}

// ==================== Streaming Standalone Regex Lexer ====================

type rxSnapCounts struct {
	escapeClasses        int
	escapedMeta          int
	groupConstructs      int
	charClasses          int
	boundedQuantifiers   int
	quantifiers          int
	alternations         int
	parenGroups          int
	unquotedSingle       int
	unquotedDouble       int
	rawWordSpaces        int
	hasCaretStart        bool
	dollarLast           bool
	ampSeen              bool
	eqSeen               bool
	inQueryPfx           bool
	headCheck            uint8
	hasQuantAlreadyForCC bool
}

type standaloneRegexLexer struct {
	dead      bool
	hasMeta   bool
	smugHit   bool
	flagGrp   bool
	ro0abHit  bool
	hexEscCnt int

	bare          rxCoreState
	openSlash     int
	slashDead     bool
	slashClosed   bool
	slashSnap     rxSnapCounts
	slashSnapOK   bool
	slashFlagsLen int
	slashInner    rxCoreState
}

type rxCoreState struct {
	dead       bool
	esc        bool
	inCC       bool
	ccStart    int
	ccHasRange bool
	ccLen      int
	parenDepth int

	waitTailLetters int
	tailLen         int
	tailKind        byte
	tailBootIdx     int

	braceMode   uint8 // 0=none, 1=\p{, 2=\x{, 3=quant{, 4=hex2, 5=\p await '{'
	braceLen    int
	braceCommas int
	braceDigB   int
	braceDigA   int
	braceBad    bool

	expectQuantTailCC bool
	pendingSemiWord   bool
	pendingCCDash     bool
	waitCaretCC       bool
	waitQueryGroup    bool
	pendingPipeSpace  bool
	pendingWordSpace  bool
	lastWordChar      bool
	unescDollar       bool
	lastCh            byte
	prev2Ch           byte
	cnt               rxSnapCounts
}

func (s *standaloneRegexLexer) reset() {
	s.dead = false
	s.hasMeta = false
	s.smugHit = false
	s.flagGrp = false
	s.ro0abHit = false
	s.hexEscCnt = 0
	s.bare = rxCoreState{}
	s.openSlash = -1
	s.slashDead = false
	s.slashClosed = false
	s.slashSnapOK = false
	s.slashFlagsLen = 0
}

func (c *rxCoreState) resolveEOF() {
	if c.braceMode == 3 {
		c.dead = true
	}
	c.braceMode = 0
	if c.waitTailLetters > 0 {
		if c.tailBootIdx != 5 {
			if c.tailLen < 3 || c.tailKind == 'b' || c.tailKind == 'B' || c.tailKind == 'A' {
				c.cnt.escapeClasses++
			}
		}
		c.waitTailLetters = 0
	}
}

func (s *standaloneRegexLexer) step(idx int, b byte, o0 uint64) {
	if s.dead {
		return
	}
	if idx >= 1024 || b == '\r' || b == '\n' {
		s.dead = true
		return
	}
	if idx == 0 {
		if b == '^' || b == '/' {
			s.hasMeta = true
		}
		if b == '/' {
			s.openSlash = 0
			s.slashInner = rxCoreState{}
		} else if b != 'm' && b != 'M' {
			s.slashDead = true
		} else {
			s.slashInner = rxCoreState{}
		}
	} else if idx == 1 {
		if s.openSlash == 0 {
			if b == '/' || b == '*' {
				s.openSlash = -1
				s.slashDead = true
			}
		} else if !s.slashDead && b == '/' {
			s.openSlash = 1
			s.hasMeta = true
		} else {
			s.slashDead = true
		}
	}
	if b == '\\' || b == '[' || b == '(' {
		s.hasMeta = true
	}
	if (o0 & (1 << rdBitRegexSmuggle)) != 0 {
		s.smugHit = true
		s.dead = true
		return
	}
	if (o0 & (1 << rdBitRegexFlagGrp)) != 0 {
		s.flagGrp = true
	}
	if (o0 & (1 << rdBitRo0ab)) != 0 {
		s.ro0abHit = true
	}

	s.bare.stepByte(idx, b, idx == 0, &s.hexEscCnt)
	if s.slashDead {
		if s.bare.dead {
			s.dead = true
		}
		return
	}
	if idx > s.openSlash {
		if s.slashClosed {
			if s.slashSnapOK && s.slashFlagsLen < 6 && isRegexFlagByte(b) {
				s.slashFlagsLen++
			} else {
				s.slashSnapOK = false
				s.slashDead = true
				if s.bare.dead {
					s.dead = true
				}
			}
			return
		}
		relIdx := idx - (s.openSlash + 1)
		if !s.slashInner.esc && !s.slashInner.inCC && b == '/' {
			s.slashClosed = true
			if relIdx >= 2 && !s.slashInner.dead {
				// Flush any pending tail-letters state before snapshotting before closing '/'
				snapCore := s.slashInner
				snapCore.resolveEOF()
				if !snapCore.dead && !snapCore.esc && !snapCore.inCC && snapCore.parenDepth == 0 {
					s.slashSnap = snapCore.cnt
					s.slashSnapOK = true
					s.slashFlagsLen = 0
					return
				}
			}
			s.slashSnapOK = false
			s.slashDead = true
			if s.bare.dead {
				s.dead = true
			}
			return
		}
		s.slashInner.stepByte(relIdx, b, relIdx == 0, nil)
		if s.slashInner.dead && s.bare.dead {
			s.dead = true
		}
	}
}

func (c *rxCoreState) stepByte(i int, b byte, atStart bool, hexEscShared *int) {
	if c.dead {
		return
	}
	if c.pendingSemiWord {
		c.pendingSemiWord = false
		if b == ' ' || b == '\t' || isWordByte(b) {
			c.dead = true
			return
		}
	}
	if c.expectQuantTailCC {
		c.expectQuantTailCC = false
		if !c.inCC && (b == '+' || b == '*' || b == '?' || b == '{') && !c.cnt.hasQuantAlreadyForCC {
			c.cnt.charClasses++
		}
	}
	if c.waitTailLetters > 0 {
		if c.tailKind == 'b' && c.tailBootIdx < 5 {
			want := "boot."
			if asciiLowerLUT[b] != want[c.tailBootIdx] {
				c.tailBootIdx = 99
			} else {
				c.tailBootIdx++
				if c.tailBootIdx == 5 {
					c.waitTailLetters = 0
				}
			}
		}
		if c.waitTailLetters > 0 {
			if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') {
				c.tailLen++
				c.waitTailLetters--
				if c.waitTailLetters == 0 && c.tailBootIdx != 5 {
					if c.tailLen < 3 || c.tailKind == 'b' || c.tailKind == 'B' || c.tailKind == 'A' {
						c.cnt.escapeClasses++
					}
				}
			} else {
				if c.tailBootIdx != 5 {
					if c.tailLen < 3 || c.tailKind == 'b' || c.tailKind == 'B' || c.tailKind == 'A' {
						c.cnt.escapeClasses++
					}
				}
				c.waitTailLetters = 0
			}
		}
	}

	if atStart {
		if b == '^' {
			c.cnt.hasCaretStart = true
		} else if b == '(' {
			c.cnt.headCheck = 1
		}
	} else if c.cnt.headCheck > 0 {
		switch {
		case c.cnt.headCheck == 1 && b == '?':
			c.cnt.inQueryPfx = true
			c.cnt.headCheck = 2
		case c.cnt.headCheck == 2 && (asciiLowerLUT[b] == 'i' || asciiLowerLUT[b] == 'm' || asciiLowerLUT[b] == 's'):
			c.cnt.headCheck = 3
		case c.cnt.headCheck == 3 && asciiLowerLUT[c.lastCh] == 'i' && asciiLowerLUT[b] == 'm':
			c.cnt.headCheck = 4
		case (c.cnt.headCheck == 3 || c.cnt.headCheck == 4) && b == ')':
			c.cnt.headCheck = 5
		case c.cnt.headCheck == 5 && b == '^':
			c.cnt.hasCaretStart = true
			c.cnt.headCheck = 0
		default:
			c.cnt.headCheck = 0
		}
	}

	c.cnt.dollarLast = b == '$' && !c.esc
	if b == '&' {
		c.cnt.ampSeen = true
	} else if b == '=' {
		c.cnt.eqSeen = true
	}

	prevUnescDollar := c.unescDollar
	c.unescDollar = false

	switch c.braceMode {
	case 1: // \p{...}
		c.braceLen++
		if b == '}' {
			if c.braceLen > 1 && c.braceLen-1 <= 24 {
				c.cnt.escapeClasses++
			}
			c.braceMode = 0
			c.prev2Ch, c.lastCh = c.lastCh, b
			return
		}
		if c.braceLen > 25 {
			c.braceMode = 0
		}
		c.prev2Ch, c.lastCh = c.lastCh, b
		return
	case 2: // \x{...}
		c.braceLen++
		if b == '}' {
			if c.braceLen > 1 && c.braceLen-1 <= 8 {
				c.cnt.escapeClasses++
			}
			c.braceMode = 0
			c.prev2Ch, c.lastCh = c.lastCh, b
			return
		}
		if c.braceLen > 9 {
			c.braceMode = 0
		}
		c.prev2Ch, c.lastCh = c.lastCh, b
		return
	case 3: // {m,n}
		if b == '}' {
			if c.braceLen == 0 || c.braceBad || c.braceDigB == 0 || (c.braceCommas == 1 && c.braceDigA > 4) || c.braceDigB > 4 {
				c.dead = true
			} else {
				c.cnt.boundedQuantifiers++
			}
			c.braceMode = 0
			c.prev2Ch, c.lastCh = c.lastCh, b
			return
		}
		c.braceLen++
		if c.braceLen > 9 {
			c.dead = true
			c.braceMode = 0
			c.prev2Ch, c.lastCh = c.lastCh, b
			return
		}
		if b >= '0' && b <= '9' {
			if c.braceCommas == 0 {
				c.braceDigB++
			} else {
				c.braceDigA++
			}
		} else if b == ',' && c.braceCommas == 0 {
			c.braceCommas++
		} else {
			c.braceBad = true
		}
		c.prev2Ch, c.lastCh = c.lastCh, b
		return
	case 4: // \x
		if c.braceLen == 0 {
			if b == '{' {
				c.braceMode = 2
				c.braceLen = 0
				c.prev2Ch, c.lastCh = c.lastCh, b
				return
			}
			if isHexChar(b) {
				c.braceLen = 1
				c.prev2Ch, c.lastCh = c.lastCh, b
				return
			}
			c.braceMode = 0
		} else if c.braceLen == 1 {
			if isHexChar(b) && hexEscShared != nil {
				*hexEscShared++
				if *hexEscShared >= 4 {
					c.dead = true
				}
			}
			c.braceMode = 0
			c.prev2Ch, c.lastCh = c.lastCh, b
			return
		}
	case 5: // \p
		c.braceMode = 0
		if b == '{' {
			c.braceMode = 1
			c.braceLen = 0
			c.prev2Ch, c.lastCh = c.lastCh, b
			return
		}
	}

	if c.esc {
		c.esc = false
		if c.inCC {
			c.ccHasRange = true
			c.ccLen++
			c.prev2Ch, c.lastCh = c.lastCh, b
			return
		}
		switch b {
		case 'd', 'D', 'w', 'W', 's', 'S', 'b', 'B', 'A', 'z', 'Z':
			c.waitTailLetters = 4
			c.tailLen = 0
			c.tailKind = b
			if b == 'b' {
				c.tailBootIdx = 1
			} else {
				c.tailBootIdx = 99
			}
		case 'p', 'P':
			c.braceMode = 5
		case 'x', 'X':
			c.braceMode = 4
			c.braceLen = 0
		case '.', '/', '-', '+', '*', '?', '(', ')', '[', ']', '{', '}', '^', '$', '|', '\\', '"', '\'':
			c.cnt.escapedMeta++
		}
		c.prev2Ch, c.lastCh = c.lastCh, b
		return
	}
	if b == '\\' {
		c.esc = true
		c.lastWordChar = false
		c.pendingWordSpace = false
		c.prev2Ch, c.lastCh = c.lastCh, b
		return
	}
	if c.inCC {
		if b == ']' && i > c.ccStart {
			c.inCC = false
			if c.ccHasRange || c.ccLen >= 3 {
				c.cnt.charClasses++
				c.cnt.hasQuantAlreadyForCC = true
			} else {
				c.cnt.hasQuantAlreadyForCC = false
			}
			c.expectQuantTailCC = true
		} else {
			c.ccLen++
			if c.pendingCCDash && b != ']' {
				c.ccHasRange = true
			}
			c.pendingCCDash = (b == '-' && i > c.ccStart)
		}
		c.prev2Ch, c.lastCh = c.lastCh, b
		return
	}

	if prevUnescDollar && b == '(' {
		c.dead = true
		return
	}
	if c.pendingPipeSpace {
		c.pendingPipeSpace = false
		if b == ' ' {
			c.dead = true
			return
		}
	}

	switch b {
	case '[':
		c.inCC = true
		c.ccHasRange = false
		c.ccLen = 0
		c.ccStart = i + 1
		c.pendingCCDash = false
		c.waitCaretCC = true
	case '(':
		c.parenDepth++
		c.cnt.parenGroups++
		c.waitQueryGroup = true
	case ')':
		if c.parenDepth <= 0 {
			c.dead = true
			return
		}
		c.parenDepth--
	case '{':
		c.braceMode = 3
		c.braceLen = 0
		c.braceCommas = 0
		c.braceDigB = 0
		c.braceDigA = 0
		c.braceBad = false
	case '}':
		c.dead = true
		return
	case '+', '*', '?':
		if b == '?' && c.waitQueryGroup {
			c.cnt.groupConstructs++
		}
		if !atStart && c.lastCh != '^' && c.lastCh != '(' && c.lastCh != '|' {
			c.cnt.quantifiers++
		}
	case '|':
		if c.parenDepth == 0 {
			if !atStart && c.lastCh == ' ' {
				c.dead = true
				return
			}
			c.pendingPipeSpace = true
		}
		c.cnt.alternations++
	case '`':
		c.dead = true
		return
	case ';':
		if c.parenDepth == 0 {
			c.dead = true
			return
		}
		c.pendingSemiWord = true
	case '\'':
		c.cnt.unquotedSingle++
	case '"':
		c.cnt.unquotedDouble++
	case ' ':
		if c.lastWordChar {
			c.pendingWordSpace = true
		}
	default:
		if c.waitCaretCC && b == '^' && i == c.ccStart {
			c.ccHasRange = true
			c.ccStart = i + 1
		}
		if c.pendingWordSpace && isWordByte(b) {
			c.cnt.rawWordSpaces++
			if c.cnt.rawWordSpaces >= 3 {
				c.dead = true
				return
			}
		}
	}
	if b != ' ' {
		c.pendingWordSpace = false
	}
	c.lastWordChar = isWordByte(b)
	if b != '[' {
		c.waitCaretCC = false
	}
	if b != '(' {
		c.waitQueryGroup = false
	}
	c.prev2Ch, c.lastCh = c.lastCh, b
	c.unescDollar = (b == '$')
}

func (s *standaloneRegexLexer) eval(n int) int32 {
	if s.dead || n < 4 || n > 1024 || !s.hasMeta {
		return 0
	}
	if s.smugHit || (!s.flagGrp && s.ro0abHit) {
		return 0
	}
	var cnt *rxSnapCounts
	var hasSlashDelim bool
	if !s.slashDead && s.slashClosed && s.openSlash >= 0 && ((s.openSlash == 0 && n >= 5) || (s.openSlash == 1 && n >= 6)) &&
		s.slashSnapOK && !s.slashInner.esc && !s.slashInner.inCC &&
		!s.slashInner.dead && s.slashInner.parenDepth == 0 && s.slashInner.braceMode == 0 {
		hasSlashDelim = true
		cnt = &s.slashSnap
	} else {
		if !s.bare.cnt.hasCaretStart && !s.bare.cnt.dollarLast && !s.bare.cnt.inQueryPfx &&
			s.bare.cnt.ampSeen && s.bare.cnt.eqSeen {
			return 0
		}
		s.bare.resolveEOF()
		if s.bare.dead || s.bare.esc || s.bare.inCC || s.bare.parenDepth != 0 {
			return 0
		}
		cnt = &s.bare.cnt
	}

	allowPrefixRegexQuote := cnt.groupConstructs >= 2 && (cnt.escapeClasses >= 1 || cnt.boundedQuantifiers >= 1)
	if cnt.unquotedSingle%2 == 1 || cnt.unquotedSingle > 8 || cnt.unquotedDouble > 8 ||
		(!allowPrefixRegexQuote && cnt.unquotedDouble%2 == 1) {
		return 0
	}

	realRegexOps := cnt.escapeClasses + cnt.groupConstructs + cnt.charClasses + cnt.boundedQuantifiers + cnt.quantifiers + cnt.alternations
	coreConstructs := cnt.escapeClasses + cnt.escapedMeta + cnt.groupConstructs + cnt.charClasses + cnt.boundedQuantifiers
	constructScore := cnt.escapeClasses*2 + cnt.escapedMeta + cnt.groupConstructs*3 + cnt.charClasses*2 + cnt.boundedQuantifiers*2
	if hasSlashDelim {
		constructScore += 2
	}
	if cnt.hasCaretStart {
		constructScore++
	}
	if cnt.dollarLast {
		constructScore++
	}
	if cnt.quantifiers >= 1 {
		constructScore++
	}
	if cnt.alternations >= 1 && (cnt.parenGroups >= 1 || cnt.hasCaretStart || hasSlashDelim) {
		constructScore++
	}

	if cnt.hasCaretStart && cnt.dollarLast && (coreConstructs+cnt.quantifiers >= 1) {
		return 94
	}
	if hasSlashDelim && (realRegexOps >= 1 || cnt.hasCaretStart || cnt.dollarLast) {
		return 94
	}
	if cnt.groupConstructs >= 1 && constructScore >= 4 {
		return 92
	}
	if constructScore >= 5 && (cnt.escapeClasses >= 1 || cnt.groupConstructs >= 1 || (cnt.charClasses >= 1 && (cnt.quantifiers >= 1 || cnt.boundedQuantifiers >= 1))) {
		return 90
	}
	return 0
}

func evalStandaloneRegexSlice(s []byte) int32 {
	var lex standaloneRegexLexer
	lex.reset()
	st := uint16(0)
	for i, b := range s {
		var o0 uint64
		st, o0, _ = standaloneRegexAC.step(st, b)
		lex.step(i, b, o0)
		if lex.dead {
			return 0
		}
	}
	return lex.eval(len(s))
}

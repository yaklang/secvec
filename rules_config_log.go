package secvec

import (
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
	clBitExcluded = iota
	clBitActiveExploit
	clBitRobotsUA
	clBitRobotsDir
	clBitMDSub
	clBitLogLevelHead
	clBitLogFmtKey
	clBitLogHTTPVer
	clBitLogZBracket
	clBitLogAccessVer
	clBitLogSpaceBracket
	clBitLogSpaceDash
)

var cfgLogAC *miniMaskAC

func init() {
	var pats []miniMaskACPat
	add := func(bit int, lits ...string) {
		for _, s := range lits {
			pats = append(pats, miniMaskACPat{bit, s})
		}
	}
	add(clBitExcluded,
		"package ", "func ", "function(", "function ", "public class ", "private class ", "#include ",
		"!function(", "webpackchunk", "module.exports", "export default", "export const ", "export interface ",
		"diff --git ", "create table ", "apiversion:", "kind: ", "jobs:\n", "runs-on:",
	)
	add(clBitActiveExploit,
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
	add(clBitRobotsUA, "user-agent:")
	add(clBitRobotsDir, "disallow:", "allow:", "crawl-delay:", "sitemap:")
	add(clBitMDSub, "\n## ", "\n### ", "\n- ")
	add(clBitLogLevelHead, " info", " warn", " error", " debug", " trace", " notice", "[info]", "[warn]", "[error]", "[debug]", "level=")
	add(clBitLogFmtKey, "msg=", "caller=", "component=", "service=", "level=")
	add(clBitLogHTTPVer, " http/1.", " http/2")
	add(clBitLogZBracket, "z] ")
	add(clBitLogAccessVer, " http/1.1\" ", " http/2.0\" ", " http/2\" ")
	add(clBitLogSpaceBracket, " [")
	add(clBitLogSpaceDash, " - ")

	cfgLogAC = newMiniMaskAC(pats)
}

// This observer has no per-byte state. Keep its large lexer buffers
// local to EOF so disabled tracks and dormant lanes need no storage.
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
		if n < 24 || st.NullBytes != 0 || !st.HasAnyActiveByte(dec, &maskCfgLogCand) {
			return
		}
		data := ctx.TrackBytes()
		if len(data) < 24 {
			return
		}
		escWS := ctx.HasFlag(id.spec.flags.logEscapedSpace)
		cand := trackLogDocument(ctx.Scratch(), st, dec, data, true)
		if cand {
			ctx.SetReg(id.spec.regs.docObsFacts, ctx.Reg(id.spec.regs.docObsFacts)|docObsDocCandidate)
		}
		if !escWS && !trackLogDocument(ctx.Scratch(), st, dec, data, false) {
			return
		}
		if escWS && !cand {
			return
		}
	}
	evalConfigLogEOF(ctx, id.spec.regs.cfgLogScore)
}

//go:noinline
func evalConfigLogEOF(ctx *ragel.ActionCtx, reg ragel.RegID) {
	var evaluator configLogTrackState
	if score := evaluator.evalBytes(ctx.TrackBytes()); score > 0 {
		ctx.SetRegMax(reg, score)
	}
}

type configLogTrackState struct {
	dead bool

	rawN      int
	sawHigh   bool
	utf8State uint8

	rawLexer   configLogCoreLexer
	unescLive  bool
	escPend    bool
	hasJSONEsc bool
	unescLexer configLogCoreLexer
}

func (c *configLogTrackState) Reset() {
	c.dead = false
	c.rawN = 0
	c.sawHigh = false
	c.utf8State = 0
	c.rawLexer.reset(configLogByteLimit)
	c.unescLive = false
	c.escPend = false
	c.hasJSONEsc = false
}

func (c *configLogTrackState) stepByte(b byte) bool {
	if c.dead {
		return false
	}
	if b == 0 {
		c.dead = true
		return false
	}
	c.rawN++
	if b >= 0x80 || c.utf8State != 0 {
		c.sawHigh = true
		c.utf8State = stepUTF8StateRune(c.utf8State, b)
	}
	if c.rawN > configLogByteLimit+configPendingSpace && c.rawLexer.trimLen() > configLogByteLimit {
		c.dead = true
		return false
	}

	if !c.unescLive && b == '\\' {
		c.unescLive = true
		if c.rawLexer.n <= configJSONByteLimit && !c.rawLexer.dead {
			c.unescLexer = c.rawLexer
			c.unescLexer.maxTrimLen = configJSONByteLimit
		} else {
			c.unescLexer.dead = true
		}
		c.escPend = true
		c.rawLexer.step(b)
		if c.rawLexer.dead && c.unescLexer.dead {
			c.dead = true
			return false
		}
		return true
	}

	c.rawLexer.step(b)

	if c.unescLive && !c.unescLexer.dead {
		if c.rawN > configJSONByteLimit {
			c.unescLexer.dead = true
		} else if c.escPend {
			c.escPend = false
			switch b {
			case '\\', '/':
				c.unescLexer.step(b)
			case '"':
				c.hasJSONEsc = true
				c.unescLexer.step('"')
			case 'n':
				c.hasJSONEsc = true
				c.unescLexer.step('\n')
			case 'r':
				c.unescLexer.step('\r')
			case 't':
				c.unescLexer.step('\t')
			case 'x', 'X', 'u', 'U':
				c.unescLexer.dead = true
			default:
				c.unescLexer.step('\\')
				c.unescLexer.step(b)
			}
		} else if b == '\\' {
			c.escPend = true
		} else {
			c.unescLexer.step(b)
		}
	}

	if c.rawLexer.dead && (!c.unescLive || c.unescLexer.dead) {
		c.dead = true
		return false
	}
	return true
}

func (c *configLogTrackState) finishScore() int32 {
	if c.dead || (c.sawHigh && c.utf8State != 0) {
		return 0
	}
	sc := c.rawLexer.eval()
	if c.unescLive && c.hasJSONEsc && sc < 80 && c.rawN <= configJSONByteLimit {
		if c.escPend {
			c.unescLexer.step('\\')
		}
		if usc := c.unescLexer.eval(); usc > sc {
			sc = usc
		}
	}
	return sc
}

func (c *configLogTrackState) evalBytes(buf []byte) int32 {
	if len(buf) < 24 {
		return 0
	}
	c.Reset()
	for i := 0; i < len(buf); i++ {
		if !c.stepByte(buf[i]) {
			return 0
		}
	}
	return c.finishScore()
}

func (c *configLogTrackState) evalString(s string) int32 {
	if len(s) < 24 {
		return 0
	}
	c.Reset()
	for i := 0; i < len(s); i++ {
		if !c.stepByte(s[i]) {
			return 0
		}
	}
	return c.finishScore()
}

type configLogCoreLexer struct {
	maxTrimLen int
	leadDone   bool
	n          int
	firstByte  byte
	lastByte   byte
	dead       bool

	pendWS       [configPendingSpace]byte
	pendWSCnt    int
	pendOverflow bool

	// Global block checks
	acState          uint16
	excluded         bool
	robotsUA         bool
	robotsDir        bool
	mdSub            bool
	sawDoubleNewline bool
	prevWasNewline   bool
	anyHashHashLine  bool
	firstLineMDH1    bool

	// Lightweight outerJSON detector so isCleanOuterJSON blocks stay rejected
	outerObjInit  uint8 // 0=unset, 1=openWS, 2=ok, 3=bad
	outerArrInit  uint8 // 0=unset, 1=openWS, 2=ok, 3=bad
	outerArrSemi  bool
	lastNonWSByte byte

	// Line accumulation
	totalLines     int
	activeLines    int
	badLines       int
	logLines       int
	cfgLines       int
	spaceDirLines  int
	kvSummaryLines int
	tableRows      int
	hasTableHeader bool
	curlyDepth     int

	curLineLen       int
	curLineBuf       [300]byte
	lineTailLast     byte
	lineAC           uint16
	lineMask64       uint32
	lineMask48       uint32
	lineMaskAll      uint32
	linePlusCnt      int
	linePipeCnt      int
	lineDashCnt      int
	lineSpaceCnt     int
	lineEqPos        int
	lineAmpSeen      bool
	lineColonPos     int
	lineColonAfter15 bool
	lineInGap        bool
	lineMultiGap     int
	lineLowerSeen    bool
}

func (l *configLogCoreLexer) reset(maxLen int) {
	l.maxTrimLen = maxLen
	l.leadDone = false
	l.n = 0
	l.firstByte = 0
	l.lastByte = 0
	l.dead = false
	l.pendWSCnt = 0
	l.pendOverflow = false
	l.acState = 0
	l.excluded = false
	l.robotsUA = false
	l.robotsDir = false
	l.mdSub = false
	l.sawDoubleNewline = false
	l.prevWasNewline = false
	l.anyHashHashLine = false
	l.firstLineMDH1 = false
	l.outerObjInit = 0
	l.outerArrInit = 0
	l.outerArrSemi = false
	l.lastNonWSByte = 0
	l.totalLines = 0
	l.activeLines = 0
	l.badLines = 0
	l.logLines = 0
	l.cfgLines = 0
	l.spaceDirLines = 0
	l.kvSummaryLines = 0
	l.tableRows = 0
	l.hasTableHeader = false
	l.curlyDepth = 0
	l.curLineLen = 0
	l.lineTailLast = 0
	l.lineAC = 0
	l.lineMask64 = 0
	l.lineMask48 = 0
	l.lineMaskAll = 0
	l.linePlusCnt = 0
	l.linePipeCnt = 0
	l.lineDashCnt = 0
	l.lineSpaceCnt = 0
	l.lineEqPos = -1
	l.lineAmpSeen = false
	l.lineColonPos = -1
	l.lineColonAfter15 = false
	l.lineInGap = false
	l.lineMultiGap = 0
	l.lineLowerSeen = false
}

func (l *configLogCoreLexer) trimLen() int {
	return l.n
}

// The document screen must account for the synthetic newline emitted
// on overflow even when the input contains no literal line terminators.
const (
	configPendingSpace  = 64
	configLogByteLimit  = 16384
	configJSONByteLimit = 4096
)

func (l *configLogCoreLexer) step(b byte) {
	if l.dead {
		return
	}
	if b == '`' {
		l.dead = true
		return
	}
	isWS := trimWSLUT[b]
	if !l.leadDone {
		if isWS {
			return
		}
		if b == '<' {
			l.dead = true
			return
		}
		l.leadDone = true
		l.firstByte = b
		if b == '{' {
			l.outerObjInit = 1
		} else if b == '[' {
			l.outerArrInit = 1
		}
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
	if l.pendOverflow {
		// Commit pending newlines/spaces safely even across wide whitespace gaps
		l.stepTrimmed('\n')
		l.pendOverflow = false
	}
	for k := 0; k < l.pendWSCnt; k++ {
		l.stepTrimmed(l.pendWS[k])
		if l.dead {
			l.pendWSCnt = 0
			return
		}
	}
	l.pendWSCnt = 0
	l.stepTrimmed(b)
}

func (l *configLogCoreLexer) stepTrimmed(b byte) {
	if l.dead {
		return
	}
	l.n++
	if l.n == 1 && b == '<' {
		l.dead = true
		return
	}
	if l.n > l.maxTrimLen {
		l.dead = true
		return
	}
	l.lastByte = b
	if !trimWSLUT[b] {
		l.lastNonWSByte = b
	}

	// Track outerJSON exactly as isCleanOuterJSON does
	if l.outerObjInit == 1 {
		if b != ' ' && b != '\t' && b != '\r' && b != '\n' {
			if b == '"' || b == '}' {
				l.outerObjInit = 2
			} else {
				l.outerObjInit = 3
			}
		}
	} else if l.outerArrInit == 1 {
		if b != ' ' && b != '\t' && b != '\r' && b != '\n' {
			if b == '{' || b == '"' || b == ']' {
				l.outerArrInit = 2
			} else {
				l.outerArrInit = 3
			}
		}
	}
	if b == ';' && l.outerArrInit == 2 {
		l.outerArrSemi = true
	}

	// Global block AC checks
	var go0 uint64
	l.acState, go0, _ = cfgLogAC.step(l.acState, b)
	if (go0 & ((1 << clBitExcluded) | (1 << clBitActiveExploit))) != 0 {
		l.excluded = true
		l.dead = true
		return
	}
	if (go0 & (1 << clBitRobotsUA)) != 0 {
		l.robotsUA = true
	}
	if (go0 & (1 << clBitRobotsDir)) != 0 {
		l.robotsDir = true
	}
	if l.robotsUA && l.robotsDir {
		l.dead = true
		return
	}
	if (go0 & (1 << clBitMDSub)) != 0 {
		l.mdSub = true
		if l.anyHashHashLine {
			l.dead = true
			return
		}
	}

	if b == '\n' {
		if l.prevWasNewline {
			l.sawDoubleNewline = true
		}
		l.prevWasNewline = true
		l.flushLine()
		return
	}
	l.prevWasNewline = false

	// Line byte ingestion (skipping trailing line spaces/CR tracked seamlessly on trim)
	if l.curLineLen == 0 && (b == ' ' || b == '\t' || b == '\r') {
		return
	}
	if l.curLineLen < len(l.curLineBuf) {
		l.curLineBuf[l.curLineLen] = b
	}
	l.curLineLen++
	if !trimWSLUT[b] {
		l.lineTailLast = b
	}
	if b >= 'a' && b <= 'z' {
		l.lineLowerSeen = true
	}
}

func (l *configLogCoreLexer) resetLineMeta() {
	l.curLineLen = 0
	l.lineTailLast = 0
	l.lineLowerSeen = false
}

func (l *configLogCoreLexer) flushLine() {
	if l.dead || l.totalLines >= 120 {
		l.resetLineMeta()
		return
	}
	l.totalLines++
	rawLine := l.curLineBuf[:minInt(l.curLineLen, len(l.curLineBuf))]
	ln := trimASCIISpaceBytes(rawLine)
	fullLen := l.curLineLen
	tailLast := l.lineTailLast
	allLowerAbsent := !l.lineLowerSeen
	l.resetLineMeta()

	if len(ln) == 0 {
		return
	}
	if sliceHasPrefixASCII(ln, "- **") || sliceHasPrefixASCII(ln, "* **") {
		l.dead = true
		return
	}
	if ln[0] == '#' {
		if (len(ln) >= 2 && ln[1] == '#') || (l.totalLines == 1 && len(ln) >= 4 && ln[1] == ' ') {
			if len(ln) >= 2 && ln[1] == '#' {
				l.anyHashHashLine = true
				if l.mdSub {
					l.dead = true
					return
				}
			}
			if l.totalLines == 1 && len(ln) >= 4 && ln[1] == ' ' {
				l.firstLineMDH1 = true
			}
		}
		return
	}
	if ln[0] == ';' && l.totalLines >= 2 {
		return
	}
	l.activeLines++

	// For lines > 300B we can still inspect prefix `ln` (which holds first 300 trimmed bytes); compute trailing state accurately.
	// Note structured logs & configs rarely exceed 300B except long log messages, and log indicators appear in the first 300B!
	if isStructuredLogLineBounded(ln) {
		l.logLines++
		return
	}

	if fullLen <= len(l.curLineBuf) && ln[0] == '[' && ln[len(ln)-1] == ']' && len(ln) >= 4 && len(ln) <= 64 {
		inner := trimBrackets(ln)
		if isConfigKeyIdentFast(inner, false) {
			l.cfgLines++
			return
		}
	}

	if tailLast == '{' && fullLen <= len(l.curLineBuf) {
		prefix := trimASCIISpaceBytes(ln[:len(ln)-1])
		if len(prefix) >= 3 && !ragel.HasAnyByteInSlice(prefix, &maskNginxBlockInvalid) {
			l.curlyDepth++
			l.cfgLines++
			return
		}
	}
	if len(ln) == 1 && ln[0] == '}' && l.curlyDepth > 0 {
		l.curlyDepth--
		l.cfgLines++
		return
	}
	if l.curlyDepth > 0 && tailLast == ';' && fullLen <= len(l.curLineBuf) {
		stmt := ln[:len(ln)-1]
		sp := findSpaceOrTab(stmt)
		if sp > 1 && isConfigKeyIdentFast(stmt[:sp], false) {
			l.cfgLines++
			return
		}
	}

	if eq := findByte(ln, '='); eq > 1 {
		k := trimASCIISpaceBytes(ln[:eq])
		if isConfigKeyIdentFast(k, false) && findByte(ln, '&') < 0 {
			l.cfgLines++
			return
		}
	}

	if colon := findByte(ln, ':'); colon > 1 {
		if colon+1 == len(ln) || ln[colon+1] == ' ' || ln[colon+1] == '\t' {
			k := trimASCIISpaceBytes(ln[:colon])
			if len(k) >= 2 && k[0] == '-' && k[1] == ' ' {
				k = trimASCIISpaceBytes(k[2:])
			}
			if isConfigKeyIdentFast(k, false) {
				l.cfgLines++
				l.kvSummaryLines++
				return
			}
			if isConfigKeyIdentFast(k, true) {
				l.kvSummaryLines++
				return
			}
		}
	}

	if len(ln) >= 3 && ln[0] == '-' && ln[1] == ' ' && countSpaceByte(ln) <= 5 && fullLen <= len(l.curLineBuf) {
		l.cfgLines++
		return
	}

	if fullLen <= len(l.curLineBuf) {
		if (ln[0] == '+' && ln[len(ln)-1] == '+' && countCharByte(ln, '-') >= 6) ||
			(ln[0] == '|' && ln[len(ln)-1] == '|' && countCharByte(ln, '|') >= 3) {
			l.tableRows++
			return
		}
	}
	if l.activeLines == 1 && (sliceHasPrefixASCII(ln, "container id ") || sliceHasPrefixASCII(ln, "name ready status ") ||
		sliceHasPrefixASCII(ln, "pod_name ready status ") || sliceHasPrefixASCII(ln, "pid user ") ||
		sliceHasPrefixASCII(ln, "proto recv-q ") || sliceHasPrefixASCII(ln, "filesystem ")) {
		l.hasTableHeader = true
		l.tableRows++
		return
	}
	if l.hasTableHeader && countSpaceByte(ln) >= 3 && tailLast != '.' {
		l.tableRows++
		return
	}

	multiGap := 0
	inGap := false
	allUpperHdr := l.activeLines == 1 && allLowerAbsent
	for i := 0; i+1 < len(ln); i++ {
		if ln[i] == ' ' && ln[i+1] == ' ' {
			if !inGap {
				multiGap++
				inGap = true
			}
		} else {
			inGap = false
		}
	}
	if multiGap >= 2 {
		if allUpperHdr {
			l.hasTableHeader = true
		}
		l.tableRows++
		return
	}

	if fullLen <= len(l.curLineBuf) && isSpaceDirectiveLineFast(ln) {
		l.spaceDirLines++
		return
	}
	l.badLines++
	if l.badLines >= 31 {
		l.dead = true
	}
}

func (l *configLogCoreLexer) eval() int32 {
	if l.dead || l.n < 24 || l.n > l.maxTrimLen || l.excluded || (l.robotsUA && l.robotsDir) {
		return 0
	}
	if l.firstByte == '<' {
		return 0
	}
	if l.n >= 4 && ((l.firstByte == '{' && l.lastNonWSByte == '}' && l.outerObjInit == 2) ||
		(l.firstByte == '[' && l.lastNonWSByte == ']' && l.outerArrInit == 2 && !l.outerArrSemi)) {
		return 0
	}
	l.flushLine()
	if l.dead {
		return 0
	}
	if (l.anyHashHashLine && l.mdSub) || (l.firstLineMDH1 && l.sawDoubleNewline && l.mdSub) {
		return 0
	}
	if l.totalLines <= 1 && !l.sawDoubleNewline {
		if l.logLines == 1 && l.activeLines == 1 {
			return 92
		}
		return 0
	}
	if l.activeLines == 0 {
		return 0
	}
	if l.logLines >= 1 && l.logLines*4 >= l.activeLines*3 {
		return 92
	}
	if l.totalLines >= 3 && l.activeLines >= 2 && l.curlyDepth == 0 && l.cfgLines*5 >= l.activeLines*4 {
		return 92
	}
	if l.totalLines >= 4 && l.activeLines >= 4 && l.curlyDepth == 0 && (l.spaceDirLines+l.cfgLines)*5 >= l.activeLines*4 && l.spaceDirLines >= 3 {
		return 90
	}
	if l.hasTableHeader && l.activeLines >= 2 && l.tableRows*4 >= l.activeLines*3 {
		return 88
	}
	if l.totalLines >= 3 && l.activeLines >= 3 {
		if l.kvSummaryLines*5 >= l.activeLines*4 {
			return 88
		}
		if l.tableRows >= 3 && l.tableRows*4 >= l.activeLines*3 {
			return 88
		}
	}
	return 0
}

// ==================== Bounded Line-Level Helpers (<= 300B line buffer, Zero Bytes/Strings) ====================

func isStructuredLogLineBounded(ln []byte) bool {
	if len(ln) < 18 {
		return false
	}
	// Bracketed levels and syslog need only a prefix and a colon.
	if ln[0] == '[' && (sliceHasPrefixASCII(ln, "[info] ") || sliceHasPrefixASCII(ln, "[warn] ") || sliceHasPrefixASCII(ln, "[error] ") ||
		sliceHasPrefixASCII(ln, "[debug] ") || sliceHasPrefixASCII(ln, "[audit] ")) && findByte(ln, ':') > 0 {
		return true
	}
	if len(ln) >= 24 && ln[3] == ' ' && ln[6] == ' ' && ln[9] == ':' && ln[12] == ':' {
		for _, mon := range [...]string{"jan ", "feb ", "mar ", "apr ", "may ", "jun ", "jul ", "aug ", "sep ", "oct ", "nov ", "dec "} {
			if sliceHasPrefixASCII(ln, mon) && findByte(ln[15:], ':') > 0 {
				return true
			}
		}
	}

	iso := len(ln) >= 24 && ln[0] >= '1' && ln[0] <= '2' && ln[1] >= '0' && ln[1] <= '9' &&
		ln[4] == '-' && ln[7] == '-' && (ln[10] == 'T' || ln[10] == 't' || ln[10] == ' ') && ln[13] == ':' && ln[16] == ':'
	c0 := asciiLowerLUT[ln[0]]
	logfmt := (c0 == 'l' || c0 == 't') && (sliceHasPrefixASCII(ln, "level=info ") || sliceHasPrefixASCII(ln, "level=warn ") ||
		sliceHasPrefixASCII(ln, "level=warning ") || sliceHasPrefixASCII(ln, "level=error ") || sliceHasPrefixASCII(ln, "level=debug ") ||
		sliceHasPrefixASCII(ln, "ts=20") || sliceHasPrefixASCII(ln, "time=\"20") || sliceHasPrefixASCII(ln, "time=20"))
	bracketDate := len(ln) >= 28 && ln[0] == '[' && ln[1] == '2' && ln[2] == '0' && ln[5] == '-' && ln[8] == '-'
	access := findByte(ln, '[') > 0

	// Only the ISO level is confined to the first 64 bytes. A timestamp
	// can also lead an access log whose bracket or HTTP version comes later.
	if !logfmt && !bracketDate && !access {
		if !iso {
			return false
		}
		ln = ln[:min(len(ln), 64)]
	}
	var maskAll, mask64, mask48 uint64
	st := uint16(0)
	for i := 0; i < len(ln); i++ {
		var o0 uint64
		st, o0, _ = cfgLogAC.step(st, ln[i])
		maskAll |= o0
		if i < 64 {
			mask64 |= o0
		}
		if i < 48 {
			mask48 |= o0
		}
	}
	if iso && (mask64&(1<<clBitLogLevelHead)) != 0 {
		return true
	}
	if logfmt && (maskAll&(1<<clBitLogFmtKey)) != 0 {
		return true
	}
	if bracketDate && ((maskAll&(1<<clBitLogHTTPVer)) != 0 || (mask48&(1<<clBitLogZBracket)) != 0) {
		return true
	}
	if access && (maskAll&(1<<clBitLogSpaceBracket)) != 0 && (maskAll&(1<<clBitLogSpaceDash)) != 0 && (maskAll&(1<<clBitLogAccessVer)) != 0 {
		return true
	}
	return false
}

func isSpaceDirectiveLineFast(ln []byte) bool {
	if sliceEqualASCII(ln, "global") || sliceEqualASCII(ln, "defaults") {
		return true
	}
	if len(ln) < 5 || len(ln) > 96 || ragel.HasAnyByteInSlice(ln, &maskSpaceDirInvalid) {
		return false
	}
	last := ln[len(ln)-1]
	if last == '.' || last == '!' || last == ',' {
		return false
	}
	sp := findSpaceOrTab(ln)
	if sp < 3 || sp > 28 {
		return false
	}
	key := ln[:sp]
	if key[0] < 'a' || key[0] > 'z' {
		return false
	}
	for _, b := range key {
		if !((b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_' || b == '-') {
			return false
		}
	}
	for _, proseStop := range []string{
		"the", "and", "for", "this", "that", "with", "from", "when", "where", "what", "how",
		"please", "can", "you", "are", "not", "all", "use", "set", "select", "union", "update",
		"insert", "delete", "drop", "ignore", "forget", "reveal", "alert", "rule",
	} {
		if len(key) == len(proseStop) && sliceEqualASCII(key, proseStop) {
			return false
		}
	}
	rest := trimASCIISpaceBytes(ln[sp+1:])
	if len(rest) == 0 || countSpaceByte(rest) > 3 {
		return false
	}
	return true
}

func isConfigKeyIdentFast(k []byte, allowSpaces bool) bool {
	if len(k) < 2 || len(k) > 48 {
		return false
	}
	if len(k) >= 2 && ((k[0] == '"' && k[len(k)-1] == '"') || (k[0] == '\'' && k[len(k)-1] == '\'')) {
		k = k[1 : len(k)-1]
	}
	if len(k) < 2 {
		return false
	}
	spaces := 0
	for i, b := range k {
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-' || b == '.' || b == '/' {
			continue
		}
		if allowSpaces && b == ' ' && i > 0 && i+1 < len(k) {
			spaces++
			if spaces <= 2 {
				continue
			}
		}
		return false
	}
	return true
}

func trimBrackets(b []byte) []byte {
	i := 0
	for i < len(b) && (b[i] == '[' || b[i] == ']') {
		i++
	}
	j := len(b)
	for j > i && (b[j-1] == '[' || b[j-1] == ']') {
		j--
	}
	return b[i:j]
}

func findSpaceOrTab(b []byte) int {
	for i, c := range b {
		if c == ' ' || c == '\t' {
			return i
		}
	}
	return -1
}

func countSpaceByte(b []byte) int {
	cnt := 0
	for _, c := range b {
		if c == ' ' {
			cnt++
		}
	}
	return cnt
}

func countCharByte(b []byte, ch byte) int {
	cnt := 0
	for _, c := range b {
		if c == ch {
			cnt++
		}
	}
	return cnt
}

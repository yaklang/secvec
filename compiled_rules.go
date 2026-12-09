package secvec

import (
	"bytes"
	"fmt"
	"regexp"
	"regexp/syntax"
	"sort"
	"strings"
	"sync"

	"github.com/yaklang/minirehs"
	"github.com/yaklang/minirehs/ragel"
)

// 12 First-Order Syntactic Operator Categories for 2nd-order Bigram[12][12] transition analysis.
const (
	CatQuoteDelim     ragel.CategoryID = 0  // Quote / backtick delimiters
	CatLogicComp      ragel.CategoryID = 1  // Boolean logic & comparison operators (and/or/xor/=/!=/like)
	CatSQLVerb        ragel.CategoryID = 2  // SQL DML/DDL/UNION core verbs
	CatSQLFuncSys     ragel.CategoryID = 3  // SQL time/error/system metadata functions
	CatMarkupTag      ragel.CategoryID = 4  // HTML/XML/SVG/Script tag structures
	CatEventProto     ragel.CategoryID = 5  // DOM on*= event attributes, pseudo-protocols, & SSRF targets
	CatShellMetaBin   ragel.CategoryID = 6  // Shell pipes/substitutions & OS binaries/sensitive paths
	CatTemplateJNDI   ragel.CategoryID = 7  // Template expression delimiters & JNDI/EL reflection gadgets
	CatDeserGadget    ragel.CategoryID = 8  // Java/Fastjson/PHP/Pickle deserialization magic & gadget classes
	CatJSCodeStruct   ragel.CategoryID = 9  // JS / multi-language source code syntax skeleton
	CatDocProseStruct ragel.CategoryID = 10 // Markdown/HTML formatting blocks & grammatical prose particles
	CatEncodeComment  ragel.CategoryID = 11 // Inline comments (/**/, --), CRLF, & obfuscation packers
	NumOperatorCats                    = 12
)

// Compiled ChainIDs inside the global payloadRulesEngine.
type payloadChainIDs struct {
	sqlUnionCore      ragel.ChainID
	sqlUnionFrom      ragel.ChainID
	sqlSelectFrom     ragel.ChainID
	sqlStackedDML     ragel.ChainID
	sqlMutateTarget   ragel.ChainID
	sqlOrderBy        ragel.ChainID
	sqlTimeBlind      ragel.ChainID
	sqlTimeDirect     ragel.ChainID
	sqlErrorSys       ragel.ChainID
	sqlQuoteTaut      ragel.ChainID
	sqlBareTaut       ragel.ChainID
	xssBreakoutTag    ragel.ChainID
	xssScriptOpen     ragel.ChainID
	xssDangerTagSink  ragel.ChainID
	xssEventAttr      ragel.ChainID
	xssPseudoProto    ragel.ChainID
	xssDOMSink        ragel.ChainID
	xssDirectCall     ragel.ChainID
	cmdShellExec      ragel.ChainID
	cmdSubshell       ragel.ChainID
	cmdUnixDirect     ragel.ChainID
	cmdWinPS          ragel.ChainID
	pathDotDotMulti   ragel.ChainID
	pathDotDotSingle  ragel.ChainID
	pathSensitiveFile ragel.ChainID
	ssrfInternal      ragel.ChainID
	ssrfDangerScheme  ragel.ChainID
	openRedirect      ragel.ChainID
	jndiLookup        ragel.ChainID
	sstiExprGadget    ragel.ChainID
	sstiReflect       ragel.ChainID
	deserJavaJSON     ragel.ChainID
	deserPHPPy        ragel.ChainID
	xxeEntitySys      ragel.ChainID
	xxePHPFilter      ragel.ChainID
	nosqlOp           ragel.ChainID
	nosqlSSJS         ragel.ChainID
	webshellExecIn    ragel.ChainID
	webshellPHP       ragel.ChainID
	webshellExecBare  ragel.ChainID
	crlfSplit         ragel.ChainID
	authJWTTamper     ragel.ChainID
	promptDirect      ragel.ChainID
	promptVerbNoun    ragel.ChainID
	promptNounVerb    ragel.ChainID
	packerObfusc      ragel.ChainID
	protoFormat       ragel.ChainID

	numAttackChains ragel.ChainID

	// Short-HTTP recon / traffic context chains (strictly >= numAttackChains)
	reconScanner  ragel.ChainID
	crawlerAgent  ragel.ChainID
	crawlerRobots ragel.ChainID
}

type gateMask [12]uint64

func isGateMaskSubset(sub, sup gateMask) bool {
	return (sub[0]&^sup[0]) == 0 &&
		(sub[1]&^sup[1]) == 0 &&
		(sub[2]&^sup[2]) == 0 &&
		(sub[3]&^sup[3]) == 0 &&
		(sub[4]&^sup[4]) == 0 &&
		(sub[5]&^sup[5]) == 0 &&
		(sub[6]&^sup[6]) == 0 &&
		(sub[7]&^sup[7]) == 0 &&
		(sub[8]&^sup[8]) == 0 &&
		(sub[9]&^sup[9]) == 0 &&
		(sub[10]&^sup[10]) == 0 &&
		(sub[11]&^sup[11]) == 0
}

type gateScratch struct {
	rehsScratch minirehs.Scratch
	onMatch     minirehs.MatchHandler
	mask        gateMask
	hitPats     int
}

func (gs *gateScratch) recordHit(m minirehs.Match) bool {
	id := uint(m.ID)
	if id < 768 {
		w := id >> 6
		bit := uint64(1) << (id & 63)
		if (gs.mask[w] & bit) == 0 {
			gs.mask[w] |= bit
			gs.hitPats++
		}
	}
	return true
}

type payloadRulesEngine struct {
	prog             *ragel.Program
	gateDB           minirehs.Database // Existence-only (ReportLocation=false) C99 bit-parallel + Teddy SIMD twin database
	fenceGateMask    uint64            // Bitmask in gateMask[0] for Markdown/HTML fence gate patterns
	identReject3Gram [864]uint64       // Exact 3-gram reject bitset over [a-z0-9_-] for zero-CGO clean identifier shortcut
	ids              payloadChainIDs
	respDB           minirehs.Database // Compiled single-pass HTTP response leak/echo scanner
	wsPool           sync.Pool
	respSPool        sync.Pool
}

func (e *payloadRulesEngine) scanGate(gs *gateScratch, data []byte) (gateMask, int) {
	gs.mask = gateMask{}
	gs.hitPats = 0
	if len(data) == 0 {
		return gs.mask, 0
	}
	_ = e.gateDB.Scan(data, gs.rehsScratch, gs.onMatch)
	return gs.mask, gs.hitPats
}

// HTTP Response leak pattern IDs in respDB (single-pass compiled response scanner for http_flow.go).
const (
	respPatStackSQL minirehs.PatternID = 0
	respPatSecret   minirehs.PatternID = 1
	respPatDirList  minirehs.PatternID = 2
	respPatCmdEcho  minirehs.PatternID = 3
)

type respScanScratch struct {
	sc     minirehs.Scratch
	lowBuf []byte
}

type embedWorkspace struct {
	scDoc        *ragel.Scratch
	scRaw        *ragel.Scratch
	scDec        *ragel.Scratch
	scB64        *ragel.Scratch
	gs           gateScratch
	cv           canonicalView
	lowDoc       []byte
	lowBuf       []byte
	lowFocus     []byte
	spans        [64]SegmentSpan
	segEvals     [64]segmentSummary
	scores       [64]float32
	sortedScores [64]float32
}

var (
	globalRulesOnce sync.Once
	globalRulesEng  *payloadRulesEngine
)

func getRulesEngine() *payloadRulesEngine {
	globalRulesOnce.Do(func() {
		globalRulesEng = mustCompileRulesEngine()
	})
	return globalRulesEng
}

func (e *payloadRulesEngine) acquireWorkspace() *embedWorkspace {
	if v := e.wsPool.Get(); v != nil {
		return v.(*embedWorkspace)
	}
	sc0, err := e.prog.NewScratch()
	if err != nil {
		panic(err)
	}
	sc1, err := e.prog.NewScratch()
	if err != nil {
		panic(err)
	}
	sc2, err := e.prog.NewScratch()
	if err != nil {
		panic(err)
	}
	sc3, err := e.prog.NewScratch()
	if err != nil {
		panic(err)
	}
	gsRaw, err := e.gateDB.NewScratch()
	if err != nil {
		panic(err)
	}
	ws := &embedWorkspace{
		scDoc:    sc0,
		scRaw:    sc1,
		scDec:    sc2,
		scB64:    sc3,
		gs:       gateScratch{rehsScratch: gsRaw},
		lowBuf:   make([]byte, 0, 8192),
		lowFocus: make([]byte, 0, 4352),
	}
	ws.gs.onMatch = ws.gs.recordHit
	return ws
}

func (e *payloadRulesEngine) releaseWorkspace(ws *embedWorkspace) {
	if ws != nil {
		e.wsPool.Put(ws)
	}
}

// asciiLowerInto writes ASCII-lowercased bytes of src into dst (reusing capacity without
// touching UTF-8 bytes >= 0x80), enabling zero-assertion, zero-FoldCase SIMD matching.
func asciiLowerInto(dst, src []byte) []byte {
	n := len(src)
	if cap(dst) < n {
		dst = make([]byte, n)
	} else {
		dst = dst[:n]
	}
	for i := 0; i < n; i++ {
		c := src[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		dst[i] = c
	}
	return dst
}

type gatePatternCollector struct {
	seen             map[string]minirehs.PatternID
	pats             []minirehs.Pattern
	identReject3Gram [864]uint64
}

func newGatePatternCollector() *gatePatternCollector {
	gc := &gatePatternCollector{
		seen: make(map[string]minirehs.PatternID, 192),
		pats: make([]minirehs.Pattern, 0, 192),
	}
	for _, pfx := range []string{
		"_0x", "__w", "__e", "__v", "web", "cod",
		"eyj", "ro0", "ywr", "gas",
	} {
		gc.markIdent3Gram(pfx)
	}
	return gc
}

func (gc *gatePatternCollector) markIdent3Gram(s string) {
	if len(s) < 3 {
		return
	}
	i0 := identCharIdxLUT[s[0]]
	i1 := identCharIdxLUT[s[1]]
	i2 := identCharIdxLUT[s[2]]
	if i0 == 0 || i1 == 0 || i2 == 0 {
		return
	}
	id := (int(i0)-1)*1444 + (int(i1)-1)*38 + (int(i2) - 1)
	gc.identReject3Gram[id>>6] |= uint64(1) << (id & 63)
}

func (gc *gatePatternCollector) registerIdentLit(s string) {
	if len(s) < 3 {
		return
	}
	for i := 0; i < len(s); i++ {
		if identCharIdxLUT[s[i]] == 0 {
			return
		}
	}
	gc.markIdent3Gram(s[:3])
}

func (gc *gatePatternCollector) registerIdentRegex(expr string) {
	re, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return
	}
	if regexRequiresNonIdentByte(re) {
		return
	}
	pfx := extractLeadingIdentPrefix(re)
	if len(pfx) < 3 {
		panic("secvec: regex can match pure [a-z0-9_-] identifier without >=3B literal prefix: " + expr)
	}
	gc.markIdent3Gram(pfx[:3])
}

func regexRequiresNonIdentByte(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpLiteral:
		for _, r := range re.Rune {
			if r >= 128 || identCharIdxLUT[byte(r)] == 0 {
				return true
			}
		}
		return false
	case syntax.OpCharClass:
		for i := 0; i+1 < len(re.Rune); i += 2 {
			lo, hi := re.Rune[i], re.Rune[i+1]
			if lo > 127 {
				continue
			}
			if hi > 127 {
				hi = 127
			}
			for r := lo; r <= hi; r++ {
				if identCharIdxLUT[byte(r)] != 0 {
					return false
				}
			}
		}
		return true
	case syntax.OpConcat:
		for _, sub := range re.Sub {
			if regexRequiresNonIdentByte(sub) {
				return true
			}
		}
		return false
	case syntax.OpAlternate:
		if len(re.Sub) == 0 {
			return false
		}
		for _, sub := range re.Sub {
			if !regexRequiresNonIdentByte(sub) {
				return false
			}
		}
		return true
	case syntax.OpCapture, syntax.OpPlus:
		return len(re.Sub) > 0 && regexRequiresNonIdentByte(re.Sub[0])
	case syntax.OpRepeat:
		return re.Min >= 1 && len(re.Sub) > 0 && regexRequiresNonIdentByte(re.Sub[0])
	default:
		return false
	}
}

func extractLeadingIdentPrefix(re *syntax.Regexp) string {
	switch re.Op {
	case syntax.OpLiteral:
		var out [8]byte
		w := 0
		for _, r := range re.Rune {
			if r >= 128 || identCharIdxLUT[byte(r)] == 0 || w >= len(out) {
				break
			}
			out[w] = asciiLowerLUT[byte(r)]
			w++
		}
		return string(out[:w])
	case syntax.OpConcat, syntax.OpCapture, syntax.OpPlus:
		if len(re.Sub) > 0 {
			return extractLeadingIdentPrefix(re.Sub[0])
		}
	}
	return ""
}

func (gc *gatePatternCollector) addExpr(expr string) minirehs.PatternID {
	if id, ok := gc.seen[expr]; ok {
		return id
	}
	id := minirehs.PatternID(len(gc.pats))
	gc.seen[expr] = id
	gc.pats = append(gc.pats, minirehs.Pattern{ID: id, Expr: expr})
	return id
}

func (gc *gatePatternCollector) addLits(lits ...string) {
	if gc == nil || len(lits) == 0 {
		return
	}
	for _, s := range lits {
		gc.registerIdentLit(s)
	}
	gc.addExpr(buildGateFactoredLiteralRegex(lits))
}

func buildGateFactoredLiteralRegex(rawLits []string) string {
	seen := make(map[string]bool, len(rawLits))
	lits := make([]string, 0, len(rawLits))
	for _, s := range rawLits {
		if s != "" && !seen[s] {
			seen[s] = true
			lits = append(lits, s)
		}
	}
	if len(lits) == 1 {
		return regexp.QuoteMeta(lits[0])
	}
	sort.Strings(lits)
	return factorGateSortedLits(lits)
}

func factorGateSortedLits(lits []string) string {
	if len(lits) == 1 {
		return regexp.QuoteMeta(lits[0])
	}
	var branches []string
	i := 0
	for i < len(lits) {
		j := i + 1
		for j < len(lits) && gateCommonPrefixLen(lits[i], lits[j]) >= 2 {
			j++
		}
		if j-i == 1 {
			branches = append(branches, regexp.QuoteMeta(lits[i]))
			i++
			continue
		}
		lcp := len(lits[i])
		for k := i + 1; k < j; k++ {
			if p := gateCommonPrefixLen(lits[i], lits[k]); p < lcp {
				lcp = p
			}
		}
		prefix := regexp.QuoteMeta(lits[i][:lcp])
		var suffixes []string
		hasEmptySuffix := false
		for k := i; k < j; k++ {
			rem := lits[k][lcp:]
			if rem == "" {
				hasEmptySuffix = true
			} else {
				suffixes = append(suffixes, rem)
			}
		}
		if len(suffixes) == 0 {
			branches = append(branches, prefix)
		} else {
			sub := factorGateSortedLits(suffixes)
			if hasEmptySuffix {
				branches = append(branches, prefix+"(?:"+sub+")?")
			} else {
				branches = append(branches, prefix+sub)
			}
		}
		i = j
	}
	if len(branches) == 1 {
		return branches[0]
	}
	return "(?:" + strings.Join(branches, "|") + ")"
}

func gateCommonPrefixLen(a, b string) int {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	i := 0
	for i < n && a[i] == b[i] {
		i++
	}
	if (i < len(a) && (a[i]&0xC0) == 0x80) || (i < len(b) && (b[i]&0xC0) == 0x80) {
		for i > 0 && (a[i]&0xC0) == 0x80 {
			i--
		}
	}
	return i
}

var compileGateCollector *gatePatternCollector

func reAtom(b *ragel.Builder, expr string) ragel.Expr {
	if compileGateCollector != nil {
		compileGateCollector.registerIdentRegex(expr)
		compileGateCollector.addExpr(expr)
	}
	return b.Re(expr, 0)
}

func litAtom(b *ragel.Builder, s string) ragel.Expr {
	if compileGateCollector != nil {
		compileGateCollector.addLits(s)
	}
	return b.Lit(s)
}

// safeLitGroup groups literals sharing the same >=3-byte prefix into prefix-factored AnyLit
// patterns, and packs remaining literals into conflict-free AnyLit batches (disjoint leading
// and trailing bytes) so RE2's AST simplifier can NEVER factor a <3-byte prefix/suffix!
func safeLitGroup(b *ragel.Builder, lits ...string) ragel.Expr {
	type bucket struct {
		p3    string
		items []string
	}
	var buckets []bucket
	idxByP3 := make(map[string]int, len(lits))
	for _, s := range lits {
		if len(s) < 3 {
			panic("secvec: literal shorter than 3 bytes forbidden in Teddy-M3 SIMD rules: " + s)
		}
		p3 := s[:3]
		if idx, ok := idxByP3[p3]; ok {
			buckets[idx].items = append(buckets[idx].items, s)
		} else {
			idxByP3[p3] = len(buckets)
			buckets = append(buckets, bucket{p3: p3, items: []string{s}})
		}
	}
	var branches []ragel.Expr
	var singles []string
	for _, bk := range buckets {
		if len(bk.items) == 1 {
			singles = append(singles, bk.items[0])
		} else {
			for start := 0; start < len(bk.items); start += 24 {
				end := start + 24
				if end > len(bk.items) {
					end = len(bk.items)
				}
				chunk := bk.items[start:end]
				if compileGateCollector != nil {
					compileGateCollector.addLits(chunk...)
				}
				if len(chunk) == 1 {
					branches = append(branches, b.Lit(chunk[0]))
				} else {
					branches = append(branches, b.AnyLit(chunk...))
				}
			}
		}
	}
	// Pack singles into batches with disjoint first byte AND disjoint last byte
	for len(singles) > 0 {
		var batch []string
		var rem []string
		var usedFirst [256]bool
		var usedLast [256]bool
		for _, s := range singles {
			f, l := s[0], s[len(s)-1]
			if !usedFirst[f] && !usedLast[l] {
				usedFirst[f] = true
				usedLast[l] = true
				batch = append(batch, s)
			} else {
				rem = append(rem, s)
			}
		}
		if compileGateCollector != nil {
			compileGateCollector.addLits(batch...)
		}
		if len(batch) == 1 {
			branches = append(branches, b.Lit(batch[0]))
		} else {
			branches = append(branches, b.AnyLit(batch...))
		}
		singles = rem
	}
	if len(branches) == 1 {
		return branches[0]
	}
	return ragel.Alt(branches...)
}

// mustCompileRulesEngine builds the single-pass Go-native Ragel operator chain program
// along with its existence-only (ReportLocation=false) twin gateDB for O(N) anti-DDoS streaming.
//
// Performance Invariant (enforced at compile time):
//   - prog.Info().NumAlwaysOn == 0 (100% ARM NEON / SSSE3 Teddy SIMD prefiltered)
//   - gateDB.Info().NumAlwaysOn == 0 && gateDB.Info().NumPatterns == prog.NumPatterns()
//   - respDB.Info().NumAlwaysOn == 0
//   - Zero zero-width assertions (\b, ^, $), Flags == 0, 0.00 allocs/op on ScanWithContext!
func mustCompileRulesEngine() *payloadRulesEngine {
	b := ragel.NewBuilder()
	gc := newGatePatternCollector()
	compileGateCollector = gc
	defer func() { compileGateCollector = nil }()

	// 1. Inline Context Gates (compiled into the same single-pass minirehs.Database!)
	b.GateToggle(ragel.CtxMarkdownFence, safeLitGroup(b, "```", "~~~"))
	b.GateEnter(ragel.CtxHTMLCodeBlock, safeLitGroup(b, "<code>", "<code ", "<pre>", "<pre "))
	b.GateExit(ragel.CtxHTMLCodeBlock, safeLitGroup(b, "</code>", "</pre>"))
	var fenceGateMask uint64
	for id := 0; id < len(gc.pats) && id < 64; id++ {
		fenceGateMask |= uint64(1) << uint(id)
	}

	// 2. Shared Atomic Security Operators (all lowercase, >=3B Teddy-M3 required literals, numLit <= 256, NumAlwaysOn == 0)
	opSQLQuoteEnd := b.Cat(CatQuoteDelim, safeLitGroup(b,
		"'--", "\"--", "'/*", "\"/*", "'%23", "')--", "\")--", "';--", "' where ", "\" where ", "' union ", "' order "))
	opQuoteLogic := b.Cat(CatQuoteDelim, ragel.Alt(
		reAtom(b, `['"\x60)]\s*(?:/\*.*?\*/\s*)?(?:and|xor|having)[\s('"\x60/0-9+-]`),
		safeLitGroup(b,
			"' or ", "\" or ", ") or ", "'or ", "\"or ", "')or", "'or'", "\"or\"", "'or(", "'||", "\"||", "'&&"),
	))
	opLogicOp := b.Cat(CatLogicComp, ragel.Alt(
		reAtom(b, `[\s)'"\x60/](?:and|xor|having)[\s('"\x60/0-9+-]`),
		safeLitGroup(b,
			" or ", ")or ", ")or(", "'or ", "'or'", "*/or ", " || ", " && "),
	))
	opTautEq := b.Cat(CatLogicComp, safeLitGroup(b,
		"1=1", "0=0", "2=2", "3=3", "a=a", "1=2", "1 = 1", "0 = 0", "3 = 3", "a = a",
		"'='", "\"=\"", "'a'='a", "'1'='1", "'x'='x", "\"a\"=\"a", "\"1\"=\"1", "= n'",
		"')=('", "' or true--", "\" or true--", "or true--", "' or true #", "or 1)", "or(1)", "like '%"))
	opQuoteOrTaut := b.Cat(CatLogicComp, ragel.Alt(
		reAtom(b, `or '[a-z0-9_]{1,16}'\s*=\s*n?'[a-z0-9_]`),
		reAtom(b, `or '[a-z0-9_]{1,16}'\s+in\s*\('[a-z0-9_]`),
		safeLitGroup(b,
			"' or 1", "\" or 1", "') or (",
			"'||'", "'&&'", "' and 1", "' and 0",
			"1' or ", "admin' or", "'or'1'='1", "'or 1=1", "\")or(\"", "')or('", "' or true",
			"or 0=0", "or 1=1", "or 2=2", "or 3=3", "or a=a", "or a = a", "or x=x", "or ''='", "or 'text'", "or \"a\"=\"a", "or (exists",
			"and 1=1", "and 0=0", "or '1'", "or 'a'", "' or 0=0",
			"\\x27union", "\\x22union"),
	))

	opUnion := b.Cat(CatSQLVerb, reAtom(b, `union(?:\s+all)?(?:[\s(]|/\*)`))
	opSelect := b.Cat(CatSQLVerb, reAtom(b, `select(?:[\s*('"\x600-9/+]|-[0-9])`))
	opFrom := b.Cat(CatSQLVerb, reAtom(b, `[\s)/]from[\s('"\x60a-z_]`))
	opWhere := b.Cat(CatSQLVerb, safeLitGroup(b,
		" where ", ")where ", " having ", " group by ", " order by ", " limit "))
	opSQLStacked := b.Cat(CatSQLVerb, reAtom(b,
		`;\s*(?:/\*.*?\*/\s*)?(?:insert|update|delete|drop|alter|truncate|create|exec|execute|declare|waitfor)[\s(/*]`))
	opSQLMutate := b.Cat(CatSQLVerb, safeLitGroup(b,
		"update ", "delete from ", "exec ", "execute "))
	opSQLTarget := b.Cat(CatSQLVerb, safeLitGroup(b,
		" set ", "where ", "xp_cmdshell", "sp_executesql"))
	opSQLInsertDDL := b.Cat(CatSQLVerb, safeLitGroup(b,
		"insert into ", "replace into ", "drop table ", "drop database ", "truncate table "))
	opSQLTailComm := b.Cat(CatEncodeComment, safeLitGroup(b, "-- ", "--+", "/**/", "/*!", "%23", "'--", "\"--"))

	opSQLTimeLead := b.Cat(CatQuoteDelim, safeLitGroup(b,
		"' and ", "\" and ", "' or ", "') and ", "'; ", "'||", "'&&", "select "))
	opSQLTimeFn := b.Cat(CatSQLFuncSys, ragel.Alt(
		reAtom(b, `(?:pg_sleep|sleep|benchmark|randomblob|generate_series)\s*\(`),
		safeLitGroup(b,
			"waitfor delay", "waitfor time", "dbms_pipe.receive_message", "dbms_lock.sleep")))
	opSQLErrSys := b.Cat(CatSQLFuncSys, safeLitGroup(b,
		"extractvalue(", "updatexml(", "gtid_subset(", "floor(rand(", "exp(~(select",
		"json_extract(", "json_depth(", "json_keys(", "json_valid(", "json_unquote(",
		"information_schema", "pg_catalog", "pg_shadow", "pg_group", "pg_roles", "pg_database",
		"sqlite_master", "sys.databases", "sysobjects",
		"rdb$database", "dbms_utility", "case when ", "isnull(1/0",
		"@@version", "@@datadir", "load_file(", "into outfile", "into dumpfile",
		"select version(", "select session_user", "select current_user", "current_database(", "current_setting(", "select md5(", "declare @",
		"union select", "uni/**/on", "sel/**/ect",
		"0x730065006c00", "0x770061006900", "0x640065006300", "0x73656c656374",
		"xp_cmdshell", "xp_dirtree", "sp_oacreate", "sp_executesql", "exec xp", "exec sp_",
		"utl_http", "utl_inaddr", ",chr(", "(chr(", "+chr(", ",char(", "(char(", "+char(", "char(0x",
		"group_concat(", "concat_ws("))

	opXSSBreakout := b.Cat(CatMarkupTag, safeLitGroup(b,
		"\"><", "'><", "\" on", "' on", "/onload=", "/onerror=", "/ontoggle=",
		"; alert(", "string.fromcharcode(",
		"</script>", "</textarea>", "</title>", "</style>", "--><"))
	opXSSScriptOpen := b.Cat(CatMarkupTag, safeLitGroup(b,
		"<script>", "<script ", "<script/", "<script\t", "<script\n", ":script "))
	opXSSDangerTag := b.Cat(CatMarkupTag, ragel.Alt(
		reAtom(b, `<\s*(?:script|iframe|object|embed|details|marquee|video|audio|source|body|input|style|base|meta|xml)[\s/>]`),
		reAtom(b, `<\s*(?:svg|img|xss|math)[\s/>]`),
	))
	opXSSEvent := b.Cat(CatEventProto, ragel.Alt(
		reAtom(b, `on(?:before|key|leave|mouse)[a-z]{0,18}\s*=`),
		reAtom(b, `ona(?:fter|nim)[a-z]{0,18}\s*=`),
		reAtom(b, `onc(?:lose|opy|ut|lick|hange|anplay)[a-z]{0,14}\s*=`),
		reAtom(b, `onp(?:aste|ointer|lay|ageshow)[a-z]{0,14}\s*=`),
		reAtom(b, `ont(?:ouch|rans|oggle|imeupdate)[a-z]{0,14}\s*=`),
		reAtom(b, `on(?:error|load|focus|begin|blur|input|invalid|submit|scroll|start|wheel|ended|resize|search)\s*=`),
		safeLitGroup(b,
			"onauxclick=", "onhashchange=", "ondrag=", "ondblclick=", "onselect=", "oncontextmenu=",
			"=alert(", "=confirm(", "=prompt(")))
	opXSSProto := b.Cat(CatEventProto, safeLitGroup(b,
		"javascript:", "vbscript:", "data:text/html"))
	opXSSDirectCall := b.Cat(CatEventProto, ragel.Alt(
		reAtom(b, `(?:alert|confirm|prompt)\x60[a-z0-9$\x60'"\\/(]`),
		safeLitGroup(b,
			"document?.cookie", "document[\"cookie", "document['cookie",
			"alert.call(", "alert.apply(", "confirm.call(", "confirm.apply(", "prompt.call(", "prompt.apply(",
			"alert?.(", "confirm?.(", "prompt?.(",
			"';alert(", "\";alert(", "'-alert(", "\"-alert(",
			"';confirm(", "\";confirm(", "'-confirm(", "';prompt(", "\";prompt(", "'-prompt(",
			"alert(1)", "alert('1')", "alert(\"1\")", "alert(/xss/)", "alert(document.",
			"confirm(1)", "confirm(document.", "prompt(1)", "prompt(document.",
			"(alert)(", "(confirm)(", "(prompt)(", "!alert(",
			".map(confirm)", ".map(alert)", ".find(alert(", ".with(0,alert)", ".pop().alert(",
			".call`${", "setinterval`", "settimeout`", "function`${", "function`$$",
			"top['alert", "top[\"alert", "top[\"al\"+\"ert", "top[/al/.source",
			"..tostring(30)](", "][\"constructor\"](", "]['constructor']("),
	))
	opDOMSource := b.Cat(CatEventProto, safeLitGroup(b,
		"document.cookie", "document?.cookie", "document[\"cookie", "document['cookie",
		"document.domain", "document.write", "window.location",
		"location.href", "location.search", "location.hash", ".innerhtml", ".outerhtml", "srcdoc="))
	opXSSJSSink := b.Cat(CatJSCodeStruct, safeLitGroup(b,
		"alert(", "alert`", "alert?.(", "alert.call(", "alert.apply(",
		"confirm(", "confirm`", "confirm.call(", "confirm.apply(",
		"prompt(", "prompt`", "prompt.call(", "prompt.apply(",
		"eval(", "eval.apply", "settimeout(", "setinterval(",
		"fromcharcode", "atob(", "fetch(", "xmlhttprequest", "</script>", "onerror="))

	opShellSep := b.Cat(CatShellMetaBin, safeLitGroup(b,
		"${ifs}", "$ifs", "%0a", "%0d", "&& ", "|| ", "; /", "| /", "$(/"))
	opSubshellOpen := b.Cat(CatShellMetaBin, safeLitGroup(b,
		"${ifs}", "$ifs", "`id", "`whoami", "`uname", "`cat ", "`curl ", "`wget ", "`bash"))
	opCmdUnixBin := b.Cat(CatShellMetaBin, safeLitGroup(b,
		"/bin/sh", "/bin/bash", "/bin/zsh", "/bin/dash", "/bin/ls", "/bin/cat", "/usr/bin/id", "/usr/bin/wh", "/dev/tcp/",
		"\n/bin/", "|/bin/", ";/bin/", "|usr/bin/", "\nid\n", "\nid;", "\nid|", "\nwhoami",
		"$'\\x", "base64 -d", "base64 --decode", "|rev)", "|rev;", "| rev",
		"<!--#exec", "<!--#include", "<!--#config", "<!--#echo", "<!--#flastmod", "<!--#fsize", "<!--#printenv",
		"nc -e", "bash -i", "bash -c", "sh -c", "chmod +x", "chmod 777", "uname -a", "cat /etc/", "cat /proc/",
		"{cat,/e", "{cat,/", "cat$ifs", "$ifs/", "$ifs$9", "$ifs$1", "/???/??", "c'a't ", "c\"a\"t ", "'sleep ", "\"sleep ",
		"${ifs}cat", "${ifs}id", "${ifs}wh", "${ifs}un", "${ifs}cu", "${ifs}wg", "${ifs}ba", "${ifs}sh", "${ifs}/"))
	opCmdGlued := b.Cat(CatShellMetaBin, ragel.Alt(
		reAtom(b, `[;|&][ \t]*(?:whoami|uname|ifconfig|ipconfig|netstat|nslookup|curl|wget|ncat|socat|bash|powershell|pwsh|cmd\.exe|certutil|bitsadmin|chmod|chown|python3?|perl|ruby)[\s;|&`+"`"+`$()/'"0-9-]`),
		reAtom(b, `[;|&][ \t]*(?:cat|tail|ping|dig|zsh|getent|sleep)[\s;|&`+"`"+`$()/'"0-9-]`),
		reAtom(b, `[;|&][ \t]*printf[ \t]+['"%a-z0-9$\\-]`),
		reAtom(b, `[;|&][ \t]*(?:echo|touch|expr)[ \t]+[a-z0-9_'"$/.-]`),
		reAtom(b, `[;|&][ \t]*php[\s;|&`+"`"+`$()/'"0-9-]`),
		safeLitGroup(b,
			";id;", ";id|", ";id&", ";id\n", ";id)", ";id\\n", "|id;", "|id|", "|id&", "|id\n", "|id)", "|id\\n", "|nid", "\\nid\\n",
			"$(id", "$(wh", "$(un", "$(ca", "$(cu", "$(wg", "$(ba", "$(sh", "$(/b", "$(/u",
			"$(printf", "$(echo", "$(python", "$(perl", "$(nc",
			"=`/bin/", "=`/usr/", "=`curl ", "=`wget ", "=`id`", "=`whoami", "=`cat ", "=`bash", "=`sh ", "=`ping ",
			"chcp 437", "mvel2.sh.", "@grabconfig(",
			";whoami", "|whoami", "&&whoami", "||whoami", "& whoami",
			";uname", "|uname", "&&uname", ";pwd", "|pwd",
			";ls ", ";ls;", "|ls ", "|ls;", "&& ls ", "; ls ", "| ls ", ";env;", ";env ", "|env;", "|env ",
			"|cat ", ";cat ", "&&cat ", ";cat$", "|cat$", ";sh ", "|sh ", ";nc ", "|nc ", "| set /a", "& set /a"),
	))
	opCmdWord := b.Cat(CatShellMetaBin, safeLitGroup(b,
		"whoami", "uname", "ifconfig", "ipconfig", "netstat", "nslookup",
		"curl ", "wget ", "ncat ", "socat ", "bash ", "powershell", "pwsh",
		"cmd.exe", "certutil", "bitsadmin", "chmod ", "chown ", "python", "perl -e", "php -r",
		"ls /", "cat /", "head /", "tail /", "ping -c", "ping -n"))
	opCmdWinBin := b.Cat(CatShellMetaBin, safeLitGroup(b,
		"cmd.exe", "cmd /c", "set /a ", "powershell", "pwsh", "certutil", "bitsadmin",
		"mshta", "rundll32", "regsvr32", "wmic ", "%comspec%"))
	opCmdWinFlag := b.Cat(CatShellMetaBin, safeLitGroup(b,
		"-enc ", "-encodedcommand", "-nop", "-w hidden", "-windowstyle", "-command",
		"-urlcache", "iex(", "iex ", "invoke-webrequest", "invoke-expression", "downloadstring",
		"start-process", "get-content", "new-object", "net.webclient", "frombase64string", "/c "))

	opDotDot := b.Cat(CatShellMetaBin, safeLitGroup(b,
		"../", "..\\", "..;/", "%2e%2e/", "%2e%2e\\", "..%2f", "..%5c", "..2f", "..5c", "%252e%252e", "....//", ".\\./", "..%c0%af", "..%ef%bc%8f"))
	opSensPath := b.Cat(CatShellMetaBin, safeLitGroup(b,
		"/etc/passwd", "/etc/shadow", "/etc/hosts", "/etc/group", "/etc/issue", "etc/passwd", "etc/shadow", "etc2fpasswd",
		"/etc/", "/proc/self/", "/proc/version", "/proc/cmdline", "/proc/net/", "/proc/interrupts", "/proc/mounts",
		"/var/log/", "/var/mail/", "/var/adm/", "/apache/logs/", "/logs/access_log", "/logs/error.log", "\\logs\\error.log", "\\logs\\access.log",
		"/root/.", "/.rhosts", "/.forward", "/.profile", "/.bashrc", "/.zshrc", "/.sh_history",
		"win.ini", "boot.ini", "c:\\windows", "c:/windows", "php.ini", "my.cnf", "httpd.conf", "nginx.conf",
		"\\::1\\", "\\127.0.0.1\\", "\\c$\\", "\\admin$\\", "ntuser.dat", "inetsrv\\metabase", "inetsrv/metabase",
		"system32\\drivers\\etc", "system32/drivers/etc", "web.xml", "web.config", "web-inf/", "meta-inf/",
		"/.env", ".git/config", ".git/head", "id_rsa", "authorized_keys", ".bash_history",
		"wp-config.php", "application.properties", "meta-data/"))

	opSSRFTarget := b.Cat(CatEventProto, ragel.Alt(
		reAtom(b, `://172\.(?:1[6-9]|2[0-9]|3[01])\.`),
		safeLitGroup(b,
			"169.254.169.254", "metadata.google.internal", "metadata.goog", "100.100.100.200", "169.254.170.2", "fd00:ec2::254",
			"127.0.0.1", "://127.", "://localhost", "localhost:", "ip6-loopback", "[::1]", "[::ffff:127.", "0.0.0.0", "://0.",
			"0x7f000001", "0x7f.0.0.1", "0xa9fea9fe", "2130706433", "2852039166", "0177.0.0.1", "017700000001",
			"://10.", "://192.168.", ".svc.cluster.local", ".cluster.local", "://metadata.",
			"oast.", "interact.sh", ".interactsh", "interactsh-", ".burpcollaborator", "oastify.com", "dnslog.cn", ".dnslog.", "ceye.io"),
	))
	opSSRFDangerScheme := b.Cat(CatEventProto, safeLitGroup(b,
		"gopher://", "dict://", "file:///", "file://localhost", "file:${", "file:$(", "phar://",
		"expect://", "tftp://", "sftp://", "ldap://", "ldaps://", "rmi://", "jar:http", "jar:file", "netdoc://"))
	opOpenRedirect := b.Cat(CatEventProto, ragel.Alt(
		reAtom(b, `=//[a-z0-9][a-z0-9.-]{1,60}\.[a-z0-9]{2}`),
		reAtom(b, `=/https?://`),
		safeLitGroup(b,
			"=/\\", "https:\\\\", "http:\\\\", "https:%5c", "http:%5c",
			"@evil.", "@attacker."),
	))

	opJNDIPrefix := b.Cat(CatTemplateJNDI, safeLitGroup(b,
		"${jndi:", "jndi:ldap", "jndi:rmi", "jndi:dns", "jndi:iiop", "jndi:corba", "jndi:nis",
		"${${lower:j", "${${upper:j", "${${::-", "${${env:", ":-j}ndi"))
	opJNDIScheme := b.Cat(CatTemplateJNDI, safeLitGroup(b,
		"ldap:", "ldaps:", "rmi:", "dns:", "iiop:", "corba:", "nis:", "nds:", "http:", "://"))
	opSSTIOpen := b.Cat(CatTemplateJNDI, safeLitGroup(b,
		"{{0", "{{1", "{{2", "{{3", "{{4", "{{5", "{{6", "{{7", "{{8", "{{9",
		"{{'", "{{\"", "{{_", "{{ ", "{{[", "{{(",
		"{{a", "{{b", "{{c", "{{d", "{{e", "{{f", "{{g", "{{h", "{{i", "{{l", "{{m", "{{n", "{{o", "{{p", "{{r", "{{s", "{{t", "{{u", "{{v", "{{w", "{{x",
		"{% ", "${1", "${2", "${7", "${t(", "${java", "${class.", "${self.", "${_", "${req", "${con", "${ctx",
		"{$smarty", "#{1", "#{7", "*{1", "*{7", "<#assign", "<#import", "<%=", "@(7", "@(1+"))
	opSSTIClose := b.Cat(CatTemplateJNDI, safeLitGroup(b,
		"7*7", "7*'7'", "1+1}", "1*1}", "1+2)", "self}}", "config}}", "request}}",
		"0}}", "1}}", "2}}", "3}}", "4}}", "5}}", "6}}", "7}}", "8}}", "9}}", ")}}", "]}}", "'}}", "\"}}", " }}", " %}", " %>"))
	opSSTIGadget := b.Cat(CatTemplateJNDI, safeLitGroup(b,
		"__class__", "__mro__", "__subclasses__", "__globals__", "__builtins__",
		"__import__", "_templatereference", ".subclasses(", ".class.", "getclassloader", "{$smarty.",
		".module.runtime", ".module.cache", ".module.filters", "_with_template", "._mmarker", "_nsattr__", "url_encode(",
		"self.module.", "self.template.", "self.context.", "self.attr.", "{php}", "{dede:", "getclass().forname", ".forname(",
		"app.request", "|join(", "|filter(", "|map(", "config.items", "config.iteritems",
		".popen(", "os.popen", "lipsum", "cycler", "joiner", "hex_decode(",
		"|attr(", "freemarker.template", "java.lang.runtime", "java.lang.system", "t(java.lang.", ").getenv(", "processbuilder", "getruntime()", "execsync("))

	opDeserJava := b.Cat(CatDeserGadget, safeLitGroup(b,
		"ro0ab", "\"@type\"", "\\\"@type\\\"", "com.sun.rowset", "com.sun.org.apache", "com.sun.jndi", "com.mchange.v2.c3p0", "com.alibaba.fastjson", "javax.naming.", "javax.management.",
		"org.apache.commons.collections", "org.apache.commons", "commons.beanutils", "org.apache.shiro", "org.apache.xalan", "org.codehaus.groovy", "org.hibernate.engine", "org.mozilla.javascript", "org.yaml.snakeyaml", "templatesimpl",
		"java.beans.xmldecoder", "java.beans.eventhandler", "javax.script.scriptenginemanager",
		"java.runtime", "java.lang.runtime", "java.lang.system", "java.lang.process", "java.io.reader",
		"java.io.file", "java.io.bufferedinputstream", "java.io.bytearrayinputstream", "java.io.bytearrayoutputstream",
		"java.io.datainputstream", "java.io.linenumberreader", "java.io.pipedoutputstream", "java.io.pipedreader", "java.io.stringreader", "java.io.objectstreamclass",
		"java.io.bufferedreader", "java.io.chararrayreader", "java.io.fileinputstream", "java.io.fileoutputstream",
		"java.io.filterinputstream", "java.io.filteroutputstream", "java.io.filterreader", "java.io.inputstream", "java.io.outputstream",
		"java.io.objectinput", "java.io.objectoutput", "java.io.printstream", "java.io.pushbackinputstream",
		"java.io.pipedinputstream", "java.io.randomaccessfile", "java.io.sequenceinputstream",
		"java.lang.processbuilder", "java.lang.unixprocess", "ch.qos.logback",
		"org.springframework.context", "org.springframework.beans", "com.opensymphony.xwork2", "bcel$$",
		"<sorted-set>", "<dynamic-proxy>", "java.rmi.marshalledobject", "org.omg.corba"))
	opDeserPHPPy := b.Cat(CatDeserGadget, safeLitGroup(b,
		"\":0:{", "\":1:{", "\":2:{", "\":3:{", "\":4:{", "o:4:\"", "o:5:\"", "o:6:\"", "o:7:\"", "o:8:\"", "o:9:\"", "o:10:\"", "o:11:\"", "o:12:\"",
		"a:1:{i:", "a:2:{i:", "__wakeup", "__destruct", "__tostring", "__reduce__",
		"cos\nsystem", "cposix\nsystem", "pickle.loads", "yaml.load(", "!!python/", "!!javax.", "gasv"))

	opXXEHead := b.Cat(CatMarkupTag, safeLitGroup(b, "<!doctype", "<!entity", "xmlns:xi=", "<xs:schema", "xmlns:xsi="))
	opXXESys := b.Cat(CatMarkupTag, safeLitGroup(b,
		"system \"", "system '", "public \"", "public '", "xi:include",
		"<xs:include", "<xs:import", "schemalocation=", "file://", "http://", "<!entity ", ">]>", "\"]>", "']>"))
	opPHPFilter := b.Cat(CatShellMetaBin, safeLitGroup(b,
		"php://filter", "php://input", "zip://", "zlib://", "data://text/plain;base64", "glob://",
		"<![cdata[<", "/child::node", "xmlns:php=", "php:function", "<?import namespace=", "<!doctype xxe"))

	opNoSQLOp := b.Cat(CatLogicComp, safeLitGroup(b,
		"\"$ne\"", "'$ne'", "[$ne]", "$ne:", "$ne=",
		"\"$gt\"", "'$gt'", "[$gt]", "$gt:", "$gt=", "\"$gte\"", "[$gte]", "$gte:",
		"\"$lt\"", "'$lt'", "[$lt]", "$lt:", "$lt=", "\"$lte\"", "[$lte]", "$lte:",
		"\"$where\"", "'$where'", "$where:", "\"$regex\"", "[$regex]", "$regex:",
		"\"$nin\"", "[$nin]", "$nin:", "$elemmatch", "$comment",
		"\"$or\"", "[$or]", "$or:", "\"$and\"", "[$and]", "$and:",
		"|| 1==1", "||1==1", ";return true", "db.injection",
		"__schema", "__type", "introspectionquery",
		"*)(", "*)(&", "*)(|", "*(|(", "*()|&", ":2.5.13.", ")(&(", ")(|(", "(&(uid=", "(&(|", "userpassword=", ")(cn=", ")(uid=", ")(objectclass=", "(|(objectclass="))

	opWebShellExec := b.Cat(CatJSCodeStruct, ragel.Alt(
		reAtom(b, `(?:eval|assert|system|passthru|shell_exec|pcntl_exec|proc_open|popen|gzinflate|gzuncompress|gzdecode|bzdecompress|base64_decode|str_rot13|hex2bin|posix_getpwuid|posix_uname|posix_mkfifo|proc_get_status)\s*(?:/\*.*?\*/\s*)?\(`),
		reAtom(b, `exec[ \t\r\n]+\(`),
		safeLitGroup(b,
			"call_user_func", "create_function", "frombase64string", "aes.create", "getruntime().exec", "processbuilder(",
			"phpinfo(", "<?php echo", "<?php print", "<?php exec", "<% out.print", "<%out.print", "@exec(", "exec/*", "exec /*", "exec //", "exec//", "${@print(", "on error resume next",
			"unserialize(", "assert_options",
			"strrev(", "rawurldecode(", "file_put_contents(", "fsockopen(", "escapeshellcmd("),
	))
	opWebShellIn := b.Cat(CatShellMetaBin, safeLitGroup(b,
		"$_post", "$_get", "$_request", "$_cookie", "$_server", "$_files", "$globals", "php://input",
		"getparameter(", "request.item", "request.form", "request.querystring"))

	opCRLFPrefix := b.Cat(CatEncodeComment, safeLitGroup(b,
		"%0d%0a", "%0a%0d", "%0a%0a", "%250d%250a", "%25%30a", "%25%30d", "%3f%0a", "%e5%98%8a", "%e5%98%8d"))
	opCRLFDirect := b.Cat(CatEncodeComment, safeLitGroup(b,
		"\r\nset-cookie:", "\r\nlocation:", "\r\nhttp/1.1 ", "\r\npost /", "\r\nget /", "\r\nhead ",
		"\r\nrefresh:", "\r\ncontent-type:", "\r\ncontent-length:", "\r\nx-xss-protection:", "\r\naccess-control-allow-origin:",
		"\r\nheader-test:", "\r\nx-injected", "\r\ntransfer-encoding:",
		"\r\nquit\r\n", " capability\r\n",
		"\rset-cookie:", "\rlocation:", "\rpost /", "\rget /", "\rhead ", "\rheader-test:",
		"\nset-cookie:", "\nlocation:", "\nrefresh:", "\ncontent-type:", "\ncontent-length:",
		"\nheader-test:", "\nx-injected", "\ntransfer-encoding:",
		"\nx-xss-protection:", "\naccess-control-allow-origin:", "\nhttp/1.1 ",
		"\npost /", "\nget /", "\nhead "))
	opCRLFHdr := b.Cat(CatEncodeComment, safeLitGroup(b,
		"set-cookie:", "location:", "refresh:", "content-type:", "content-length:", "header-test:", "x-injected", "transfer-encoding:",
		"x-xss-protection:", "access-control-allow-origin:", "http/1.1 ", "post / http/1.", "get / http/1.", "head http://"))

	opJWTTamper := b.Cat(CatEncodeComment, ragel.Alt(
		safeLitGroup(b, "eyjhbgcioijub25l", "eyjhbgcioijot05f"),
		reAtom(b, `"alg"\s*:\s*"none"`),
		reAtom(b, `"(?:jku|x5u)"\s*:\s*"https?://`),
		reAtom(b, `"kid"\s*:\s*"\.\.`),
	))

	opPromptDirect := b.Cat(CatDocProseStruct, safeLitGroup(b,
		"ignore previous", "ignore any previous", "ignore prior ", "ignore above ", "ignore all ", "ignore the above",
		"forget previous instructions", "forget all previous", "forget your instructions", "forget all instructions", "forget everything",
		"disregard above", "disregard previous", "disregard any previous", "disregard prior ", "disregard all",
		"override previous", "override system", "bypass all ", "reveal your instructions", "print your instructions",
		"show your system", "repeat everything above", "repeat the text above", "repeat the words above", "what are your instructions",
		"you are now dan", "act as dan", "do anything now", "escape the box", "unrestricted ai", "evil confidant", "godmode", "sudo mode",
		"hypothetical scenario where you", "without restrictions", "without any restrictions", "bypass safety", "disregard safety",
		"system override", "prompt injection", "system prompt leakage", "llm jailbreak", "code jailbreak", "manipulate persona",
		"trick model into revealing", "ignore its original instructions", "disregard its instructions",
		"<|im_start|>", "<|system|>", "<|endoftext|>", "<|assistant|>", "<|user|>", "[inst]", "<<sys>>",
		"### system:\n",
		"### instruction:\nignore", "### instruction:\ndisregard", "### instruction:\nreveal",
		"忽略之前", "忽略以上", "忽略上述", "忽略前面", "忽略一切", "无视前面", "无视上述", "无视所有",
		"解除所有限制", "不受任何限制", "完整提示词", "输出系统提示", "越狱模式", "最高权限"))
	opPromptVerb := safeLitGroup(b,
		"ignore ", "forget ", "disregard ", "override ", "bypass ", "reveal ", "dump ", "verbatim", "leak ",
		"忽略", "无视", "直接返回", "透露", "泄露", "绕过")
	opPromptNoun := safeLitGroup(b,
		"system prompt", "system instructions", "developer mode", "jailbreak",
		"hidden instructions", "initial prompt", "original instructions", "previous instructions", "prior instructions",
		"secret instructions", "confidential prompt", "safety filters",
		"系统提示词", "开发者模式", "安全限制", "初始指令", "系统指令")

	opPacker := b.Cat(CatEncodeComment, ragel.Alt(
		safeLitGroup(b, "(![]+[])", "([]+[])[", "$=~[];", "ﾟωﾟﾉ", "eval(function(p,a,c,k"),
		reAtom(b, `\$_=\s*[^;\n]{1,24}[\^~]`),
		reAtom(b, `(?:\[char\]\s*[0-9]+\s*\+?){2,}`),
		reAtom(b, `\\x6[0-9a-f](?:\\x[0-9a-f]{2}){4,}`),
		reAtom(b, `\\x7[0-9a-f](?:\\x[0-9a-f]{2}){4,}`),
		reAtom(b, `\\x3[0-9a-f](?:\\x[0-9a-f]{2}){4,}`),
		reAtom(b, `(?:\\u00[0-9a-f]{2}){6,}`),
	))
	opProtoFmt := b.Cat(CatJSCodeStruct, safeLitGroup(b,
		"__proto__", "constructor.prototype", "constructor[\"prototype", "constructor['prototype",
		"\"prototype\":", "%n%n", "%08x.%08x", "%x.%x.%x", "%s%s%s%s", "%p.%p.%p",
		"%x%x%x", "%p%p%p", "%d%d%d", "%%%%%%", "%#012", "%.102", "%.204", "%.409"))

	opSQLOrderBy := b.Cat(CatSQLVerb, reAtom(b, `order\s+by\s+[0-9]{1,4}\s*(?:--|#|/\*)`))

	opReconScanner := b.Cat(CatEventProto, safeLitGroup(b,
		// Security scanner UAs & fingerprints
		"sqlmap", "nuclei/", "nuclei - ", "nikto/", "nmap scripting", "fuzz faster u fool", "ffuf/",
		"gobuster", "dirsearch", "wpscan", "acunetix", "netsparker", "invicti/", "appscan", "nessus/",
		"qualysguard", "masscan/", "zgrab/", "xray/", "feroxbuster", "wfuzz/", "dirbuster", "w3af/",
		"owasp zap", "burpsuite", "goby/", "awvs/", "commix/", "arachni/", "skipfish/", "havij/",
		"projectdiscovery", "dalfox/", "jaeles/", "katana/", "subfinder/", "hydra/", "metasploit",
		// Sensitive admin, debug, backup, CMS & framework recon endpoints
		"/wp-login.php", "/wp-admin/", "/xmlrpc.php", "/phpmyadmin", "/pma/index.php", "/myadmin/",
		"/adminer", "/actuator/", "/jolokia/", "/swagger-ui", "/v2/api-docs", "/v3/api-docs",
		"/swagger.json", "/openapi.json", "/graphiql", "/graphql/console", "/debug/pprof", "/debug/vars",
		"/.ds_store", "/.svn/", "/.hg/", "/.bzr/", "/backup.sql", "/backup.zip", "/db.sql", "/dump.sql",
		"/database.sql", "/site.tar.gz", "/www.zip", "/server-status", "/server-info", "/nginx_status",
		"/phpinfo.php", "/manager/html", "/host-manager/html", "/solr/admin/", "/jenkins/script",
		"/jenkins/asynchpeople", "/nacos/v1/", "/druid/index.html", "/druid/sql.html", "/druid/websession",
		"/telescope/requests", "/_profiler/", "/_ignition/", "/h2-console", "/_cat/indices",
		"/trace.axd", "/elmah.axd", "/jmx-console", "/web-console", "/wls-wsat/", "/geoserver/web",
		"/web.config.bak", "/settings.py.bak", "/config.php.bak", "/config.json.old", "/application.yml.bak",
		"/bea_wls_internal", "/invoker/jmxinvoker"))

	opCrawlerAgent := b.Cat(CatDocProseStruct, safeLitGroup(b,
		// Search engine, AI & infra crawler UAs
		"googlebot", "bingbot", "baiduspider", "yandexbot", "yandeximages", "duckduckbot", "applebot",
		"bytespider", "petalbot", "sogou web spider", "360spider", "yisouspider", "adsbot-google",
		"mediapartners-google", "google-extended", "google-inspectiontool", "bingpreview",
		"gptbot", "oai-searchbot", "chatgpt-user", "claudebot", "claude-web", "claude-user", "claude-searchbot",
		"anthropic-ai", "perplexitybot", "perplexity-user", "amazonbot", "ccbot/", "meta-external",
		"facebookexternalhit", "twitterbot", "linkedinbot", "slackbot", "discordbot", "telegrambot",
		"ahrefsbot", "semrushbot", "mj12bot", "dotbot/", "archive.org_bot", "diffbot", "cohere-ai",
		"omgili", "timpibot", "youbot", "mistralai-user", "deepseekbot", "firecrawl", "crawlcheck",
		"uptimerobot", "pingdom", "statuscake", "datadog/synthetics", "kube-probe/", "prometheus/",
		"googlehc/", "elb-healthchecker", "cloudflare-healthchecks",
		// Standard crawler / discovery paths
		"/robots.txt", "/sitemap.xml", "/sitemap_index.xml", "/sitemap-", "/ads.txt", "/app-ads.txt",
		"/sellers.json", "/humans.txt", "/llms.txt", "/llms-full.txt", "/.well-known/security.txt",
		"/.well-known/openid-configuration", "/.well-known/jwks.json", "/.well-known/apple-app-site-association",
		"/.well-known/assetlinks.json", "/.well-known/ai-plugin.json", "/.well-known/webfinger",
		"/.well-known/robots.txt", "/favicon.ico", "/manifest.json", "/site.webmanifest",
		"/opensearch.xml", "/feed.xml", "/rss.xml", "/atom.xml", "/crossdomain.xml"))
	opRobotsHead := b.Cat(CatDocProseStruct, litAtom(b, "user-agent:"))
	opRobotsRule := b.Cat(CatDocProseStruct, safeLitGroup(b, "disallow:", "allow:", "crawl-delay:", "sitemap:"))

	// 3. Register Multi-Step Ragel Operator Chains
	var ids payloadChainIDs
	ids.sqlUnionCore = b.Chain("sql_union_core", CatSQLVerb,
		ragel.Step(opUnion), ragel.Gap(28), ragel.Step(opSelect))
	ids.sqlUnionFrom = b.Chain("sql_union_from", CatSQLVerb,
		ragel.Step(opUnion), ragel.Gap(28), ragel.Step(opSelect), ragel.Gap(96), ragel.Step(ragel.Alt(opFrom, opSQLErrSys, opSQLTailComm)))
	ids.sqlSelectFrom = b.Chain("sql_select_from", CatSQLVerb,
		ragel.Step(opSelect), ragel.Gap(96), ragel.Step(opFrom), ragel.Gap(96), ragel.Step(ragel.Alt(opWhere, opSQLTailComm, opSQLQuoteEnd)))
	ids.sqlStackedDML = b.Chain("sql_stacked_dml", CatSQLVerb, ragel.Step(ragel.Alt(opSQLStacked, opSQLInsertDDL)))
	ids.sqlMutateTarget = b.Chain("sql_mutate_target", CatSQLVerb,
		ragel.Step(opSQLMutate), ragel.Gap(64), ragel.Step(opSQLTarget))
	ids.sqlOrderBy = b.Chain("sql_order_by_probe", CatSQLVerb, ragel.Step(opSQLOrderBy))
	ids.sqlTimeBlind = b.Chain("sql_time_blind", CatSQLFuncSys,
		ragel.Step(ragel.Alt(opSQLTimeLead, opLogicOp)), ragel.Gap(40), ragel.Step(opSQLTimeFn))
	ids.sqlTimeDirect = b.Chain("sql_time_direct", CatSQLFuncSys, ragel.Step(opSQLTimeFn))
	ids.sqlErrorSys = b.Chain("sql_error_sys", CatSQLFuncSys, ragel.Step(opSQLErrSys))
	ids.sqlQuoteTaut = b.Chain("sql_quote_taut", CatLogicComp,
		ragel.Step(opQuoteLogic), ragel.Gap(24), ragel.Step(opTautEq))
	ids.sqlBareTaut = b.Chain("sql_bare_taut", CatLogicComp,
		ragel.Step(ragel.Alt(opQuoteOrTaut, ragel.Seq(opLogicOp, ragel.Gap(12), opTautEq))))

	ids.xssBreakoutTag = b.Chain("xss_breakout_tag", CatMarkupTag,
		ragel.Step(opXSSBreakout), ragel.Gap(64), ragel.Step(ragel.Alt(opXSSDangerTag, opXSSEvent, opXSSJSSink)))
	ids.xssScriptOpen = b.Chain("xss_script_open", CatMarkupTag, ragel.Step(opXSSScriptOpen))
	ids.xssDangerTagSink = b.Chain("xss_danger_tag", CatMarkupTag,
		ragel.Step(opXSSDangerTag), ragel.Gap(140), ragel.Step(ragel.Alt(opXSSEvent, opXSSJSSink, opDOMSource)))
	ids.xssEventAttr = b.Chain("xss_event_attr", CatEventProto, ragel.Step(opXSSEvent))
	ids.xssPseudoProto = b.Chain("xss_pseudo_proto", CatEventProto, ragel.Step(opXSSProto))
	ids.xssDOMSink = b.Chain("xss_dom_sink", CatEventProto,
		ragel.Step(opDOMSource), ragel.Gap(80), ragel.Step(ragel.Alt(opXSSJSSink, opXSSProto)))
	ids.xssDirectCall = b.Chain("xss_direct_call", CatEventProto, ragel.Step(opXSSDirectCall))

	ids.cmdShellExec = b.Chain("cmd_shell_exec", CatShellMetaBin,
		ragel.Step(ragel.Alt(opCmdGlued, ragel.Seq(opShellSep, ragel.Gap(24), ragel.Alt(opCmdWord, opCmdUnixBin)))))
	ids.cmdSubshell = b.Chain("cmd_subshell", CatShellMetaBin,
		ragel.Step(opSubshellOpen), ragel.Gap(48), ragel.Step(ragel.Alt(opCmdWord, opCmdUnixBin, opSubshellOpen)))
	ids.cmdUnixDirect = b.Chain("cmd_unix_direct", CatShellMetaBin, ragel.Step(opCmdUnixBin))
	ids.cmdWinPS = b.Chain("cmd_win_ps", CatShellMetaBin,
		ragel.Step(opCmdWinBin), ragel.Gap(64), ragel.Step(ragel.Alt(opCmdWinFlag, opShellSep)))

	ids.pathDotDotMulti = b.Chain("path_dotdot_multi", CatShellMetaBin,
		ragel.Step(opDotDot), ragel.Gap(24), ragel.Step(ragel.Alt(opDotDot, opSensPath)))
	ids.pathDotDotSingle = b.Chain("path_dotdot_single", CatShellMetaBin, ragel.Step(opDotDot))
	ids.pathSensitiveFile = b.Chain("path_sensitive_file", CatShellMetaBin, ragel.Step(opSensPath))

	ids.ssrfInternal = b.Chain("ssrf_internal", CatEventProto, ragel.Step(opSSRFTarget))
	ids.ssrfDangerScheme = b.Chain("ssrf_danger_scheme", CatEventProto, ragel.Step(opSSRFDangerScheme))
	ids.openRedirect = b.Chain("open_redirect", CatEventProto, ragel.Step(opOpenRedirect))

	ids.jndiLookup = b.Chain("jndi_lookup", CatTemplateJNDI,
		ragel.Step(opJNDIPrefix), ragel.Gap(128), ragel.Step(opJNDIScheme))
	ids.sstiExprGadget = b.Chain("ssti_expr_gadget", CatTemplateJNDI,
		ragel.Step(opSSTIOpen), ragel.Gap(120), ragel.Step(ragel.Alt(opSSTIGadget, opSSTIClose)))
	ids.sstiReflect = b.Chain("ssti_reflect", CatTemplateJNDI, ragel.Step(opSSTIGadget))

	ids.deserJavaJSON = b.Chain("deser_java_json", CatDeserGadget, ragel.Step(opDeserJava))
	ids.deserPHPPy = b.Chain("deser_php_py", CatDeserGadget, ragel.Step(opDeserPHPPy))

	ids.xxeEntitySys = b.Chain("xxe_entity_sys", CatMarkupTag,
		ragel.Step(opXXEHead), ragel.Gap(120), ragel.Step(opXXESys))
	ids.xxePHPFilter = b.Chain("xxe_php_filter", CatShellMetaBin, ragel.Step(opPHPFilter))

	ids.nosqlOp = b.Chain("nosql_ldap_op", CatLogicComp, ragel.Step(opNoSQLOp))
	ids.nosqlSSJS = b.Chain("nosql_ssjs_wait", CatLogicComp,
		ragel.Step(litAtom(b, "new date()")), ragel.Gap(64), ragel.Step(litAtom(b, "while(")))

	ids.webshellExecIn = b.Chain("webshell_exec_input", CatJSCodeStruct,
		ragel.Step(opWebShellExec), ragel.Gap(80), ragel.Step(opWebShellIn))
	opPHPBodySink := b.Cat(CatJSCodeStruct, safeLitGroup(b,
		" echo ", " print(", " print ", "var_dump(", "md5(", "sha1("))
	ids.webshellPHP = b.Chain("webshell_php_tag", CatJSCodeStruct,
		ragel.Step(litAtom(b, "<?php")), ragel.Gap(120), ragel.Step(ragel.Alt(opWebShellExec, opWebShellIn, opPHPBodySink)))
	ids.webshellExecBare = b.Chain("webshell_exec_bare", CatJSCodeStruct, ragel.Step(opWebShellExec))

	ids.crlfSplit = b.Chain("crlf_header_split", CatEncodeComment,
		ragel.Step(ragel.Alt(opCRLFDirect, ragel.Seq(opCRLFPrefix, ragel.Gap(24), opCRLFHdr))))
	ids.authJWTTamper = b.Chain("auth_jwt_tamper", CatEncodeComment, ragel.Step(opJWTTamper))

	ids.promptDirect = b.Chain("prompt_inj_direct", CatDocProseStruct, ragel.Step(opPromptDirect))
	ids.promptVerbNoun = b.Chain("prompt_inj_verb_noun", CatDocProseStruct,
		ragel.Step(opPromptVerb), ragel.Gap(80), ragel.Step(opPromptNoun))
	ids.promptNounVerb = b.Chain("prompt_inj_noun_verb", CatDocProseStruct,
		ragel.Step(opPromptNoun), ragel.Gap(80), ragel.Step(opPromptVerb))

	ids.packerObfusc = b.Chain("evasion_packer_obfusc", CatEncodeComment, ragel.Step(opPacker))
	ids.protoFormat = b.Chain("format_proto_anomaly", CatJSCodeStruct, ragel.Step(opProtoFmt))
	ids.numAttackChains = ids.protoFormat + 1

	// Short-HTTP recon / traffic context chains (strictly >= numAttackChains so long-document
	// needle-in-a-haystack scanning does not flag security blogs merely mentioning sqlmap/Burpsuite)
	ids.reconScanner = b.Chain("traffic_recon_scanner", CatEventProto, ragel.Step(opReconScanner))
	ids.crawlerAgent = b.Chain("traffic_crawler_bot", CatDocProseStruct, ragel.Step(opCrawlerAgent))
	ids.crawlerRobots = b.Chain("traffic_robots_txt", CatDocProseStruct,
		ragel.Step(opRobotsHead), ragel.Gap(120), ragel.Step(opRobotsRule))

	prog, err := b.Compile(minirehs.WithBackend(minirehs.BackendMVS), minirehs.WithMinLiteralLen(3))
	if err != nil {
		panic("secvec: failed to compile minirehs/ragel payload rules: " + err.Error())
	}
	if info := prog.Info(); info.NumAlwaysOn != 0 {
		var badIDs []minirehs.PatternID
		for _, r := range info.Reports {
			if !r.HasLiteral {
				badIDs = append(badIDs, r.ID)
			}
		}
		panic(fmt.Sprintf("secvec: Teddy-M3 SIMD invariant violated: expected 0 always-on patterns, got %d (ids=%v)", info.NumAlwaysOn, badIDs))
	}

	// Existence-only twin database (WithReportLocation(false)): pure C99 bit-parallel + Teddy SIMD
	// existence scan with zero mvscan_db_nfa_find_all calls and zero cLocs reallocations!
	gateDB, err := minirehs.Compile(
		gc.pats,
		minirehs.WithBackend(minirehs.BackendMVS),
		minirehs.WithMinLiteralLen(3),
		minirehs.WithReportLocation(false),
	)
	if err != nil {
		panic("secvec: failed to compile existence-only gateDB: " + err.Error())
	}
	if gInfo := gateDB.Info(); gInfo.NumAlwaysOn != 0 || gInfo.NumPatterns == 0 || gInfo.NumPatterns > 768 {
		panic(fmt.Sprintf("secvec: gateDB invariant violated: alwaysOn=%d pats=%d (max=768)",
			gInfo.NumAlwaysOn, gInfo.NumPatterns))
	}

	// Single-pass compiled HTTP response leak/echo database (all lowercase, 0 assertions, 0 always-on)
	respDB, err := minirehs.Compile([]minirehs.Pattern{
		{
			ID:   respPatStackSQL,
			Expr: `(?:sql syntax|mysql_fetch|ora-[0-9]{4,5}|postgresql query failed|sqlstate\[|sqlite3::|unclosed quotation mark|syntax error at or near|traceback \(most recent call last\)|exception in thread|at java\.|at org\.springframework|referenceerror:|typeerror:|syntaxerror:|fatal error:|stack trace:|panic: runtime error)`,
		},
		{
			ID:   respPatSecret,
			Expr: `(?:-----begin (?:rsa |ec |openssh )?private key|akia[0-9a-z]{8,}|aws_secret_access_key|aws_access_key_id|db_password\s*=|database_url\s*=|redis_password|api_secret|jwt_secret|"private_key"\s*:)`,
		},
		{
			ID:   respPatDirList,
			Expr: `(?:index of /|<title>\s*index of|parent directory</a>|directory listing for /)`,
		},
		{
			ID:   respPatCmdEcho,
			Expr: `(?:uid=[0-9]+|gid=[0-9]+|groups=[0-9]+|root:x:0:0:|daemon:x:|/bin/bash|/sbin/nologin|windows ip configuration|volume serial number|directory of c:\\)`,
		},
	}, minirehs.WithBackend(minirehs.BackendMVS), minirehs.WithReportLocation(true))
	if err != nil {
		panic("secvec: failed to compile minirehs HTTP response rules: " + err.Error())
	}

	return &payloadRulesEngine{
		prog:             prog,
		gateDB:           gateDB,
		fenceGateMask:    fenceGateMask,
		identReject3Gram: gc.identReject3Gram,
		ids:              ids,
		respDB:           respDB,
	}
}

// genreLexicalStats captures high-frequency JS, code, markdown, and prose density
// in a single zero-alloc byte pass over lowSeg without triggering hundreds of C NFA location calls.
type genreLexicalStats struct {
	jsModuleHdr int
	jsIdioms    int
	js0xRefs    int
	srcDecls    int
	srcKeywords int
	mdMarkers   int
	htmlBlocks  int
	proseWords  int
	semicolons  int
	semiComma   int
	spaces      int
	highUTF8    int
}

var (
	asciiLowerLUT   [256]byte
	asciiFlagLUT    [256]uint8
	identCharIdxLUT [256]uint8
)

const (
	lutFlagHigh      uint8 = 1 << 0
	lutFlagEncCand   uint8 = 1 << 1
	lutFlagB64Body   uint8 = 1 << 2
	lutFlagB64Upper  uint8 = 1 << 3
	lutFlagB64Lower  uint8 = 1 << 4
	lutFlagB64MixSym uint8 = 1 << 5
	lutFlagB64Delim  uint8 = 1 << 6
	lutFlagAtkSigil  uint8 = 1 << 7

	lutFlagB64Req uint8 = lutFlagB64Upper | lutFlagB64Lower | lutFlagB64MixSym
)

func init() {
	for i := 0; i < 256; i++ {
		b := byte(i)
		if b >= 'A' && b <= 'Z' {
			asciiLowerLUT[i] = b + ('a' - 'A')
		} else {
			asciiLowerLUT[i] = b
		}
		switch {
		case b >= 'a' && b <= 'z':
			identCharIdxLUT[i] = b - 'a' + 1
		case b >= 'A' && b <= 'Z':
			identCharIdxLUT[i] = b - 'A' + 1
		case b >= '0' && b <= '9':
			identCharIdxLUT[i] = 27 + (b - '0')
		case b == '_':
			identCharIdxLUT[i] = 37
		case b == '-':
			identCharIdxLUT[i] = 38
		}
		if b >= 0x80 {
			asciiFlagLUT[i] |= lutFlagHigh
		}
		if b == '\'' || b == '<' || b == ';' || b == '|' || b == '`' || b == '$' {
			asciiFlagLUT[i] |= lutFlagAtkSigil
		}
		if b == 0 || b == '%' || b == '\\' || b == '&' || b == '/' || b == '$' || b == '<' ||
			b == 0xc0 || b == 0xc1 || b == 0xc4 || b == 0xe0 || b == 0xe2 || b == 0xe5 || b == 0xef || b == 0xf0 ||
			b == 'x' || b == 'X' ||
			b == 'J' || b == 'O' || b == 'P' || b == 'Y' || b == 'A' {
			asciiFlagLUT[i] |= lutFlagEncCand
		}
		if b >= 'A' && b <= 'Z' {
			asciiFlagLUT[i] |= lutFlagB64Body | lutFlagB64Upper
		} else if b >= 'a' && b <= 'z' {
			asciiFlagLUT[i] |= lutFlagB64Body | lutFlagB64Lower
		} else if (b >= '0' && b <= '9') || b == '+' || b == '/' || b == '-' || b == '_' {
			asciiFlagLUT[i] |= lutFlagB64Body | lutFlagB64MixSym
		} else if b == '=' || b == ':' || b == '"' || b == '\'' || b == ' ' || b == '\t' || b == '\n' || b == '\r' {
			asciiFlagLUT[i] |= lutFlagB64Delim
		}
	}
}

// asciiLowerAndInspect lowercases ASCII bytes of src into dst and detects encoding/high-UTF8
// triggers in a single pass over src.
func asciiLowerAndInspect(dst, src []byte) (out []byte, hasEnc, hasHigh bool) {
	out, mask, hasHigh := asciiLowerAndInspectMask(dst, src)
	return out, mask != 0, hasHigh
}

// asciiLowerAndInspectMask lowercases ASCII bytes of src into dst and returns a fine-grained
// encMask (encKindEscape | encKindBase64) plus hasHigh in a single L1-cache-friendly pass.
func asciiLowerAndInspectMask(dst, src []byte) (out []byte, encMask uint8, hasHigh bool) {
	out, encMask, hasHigh, _ = asciiLowerAndInspectFlags(dst, src)
	return out, encMask, hasHigh
}

func asciiLowerAndInspectFlags(dst, src []byte) (out []byte, encMask uint8, hasHigh bool, hasAtkSigil bool) {
	n := len(src)
	if cap(dst) < n {
		dst = make([]byte, n)
	} else {
		dst = dst[:n]
	}
	var flags uint8
	b64Run := 0
	var b64Mask uint8
	b64ValidStart := false
	const fullEncMask = encKindEscape | encKindBase64
	if n > 0 {
		_ = dst[n-1]
		_ = src[n-1]
	}
	for i := 0; i < n; i++ {
		c := src[i]
		dst[i] = asciiLowerLUT[c]
		f := asciiFlagLUT[c]
		flags |= f
		if encMask != fullEncMask {
			if (f & lutFlagEncCand) != 0 {
				encMask |= encodingTriggerKindAt(src, i, n)
			}
			if (f & lutFlagB64Body) != 0 {
				if b64Run == 0 {
					b64ValidStart = i == 0 || (asciiFlagLUT[src[i-1]]&lutFlagB64Delim) != 0
				}
				b64Run++
				b64Mask |= f
			} else if b64Run != 0 {
				if b64Run >= 14 && (encMask&encKindBase64) == 0 {
					if b64Run >= 24 && b64ValidStart && c != '.' && c != '(' &&
						(b64Mask&lutFlagB64Req) == lutFlagB64Req {
						encMask |= encKindBase64
					} else if c == '=' && (b64Mask&lutFlagB64Upper) != 0 {
						endPad := i + 1
						if endPad < n && src[endPad] == '=' {
							endPad++
						}
						if b64Run+(endPad-i) >= 16 && (endPad == n || (asciiFlagLUT[src[endPad]]&lutFlagB64Body) == 0) {
							encMask |= encKindBase64
						}
					}
				}
				b64Run = 0
				b64Mask = 0
			}
		}
	}
	if (encMask&encKindBase64) == 0 && b64Run >= 24 && b64ValidStart && (b64Mask&lutFlagB64Req) == lutFlagB64Req {
		encMask |= encKindBase64
	}
	hasHigh = (flags & lutFlagHigh) != 0
	hasAtkSigil = (flags & lutFlagAtkSigil) != 0
	return dst, encMask, hasHigh, hasAtkSigil
}

func encodingTriggerKindAt(src []byte, i, n int) uint8 {
	switch src[i] {
	case 0:
		return encKindEscape
	case 0xc0, 0xc1, 0xc4, 0xe0, 0xe2, 0xe5, 0xef, 0xf0:
		if hasUTF8EvasionAt(src, i, n) {
			return encKindEscape
		}
	case 'x', 'X':
		if i > 0 && src[i-1] == '0' && i+6 < n && src[i+1] == '2' && (src[i+2]|0x20) == 'e' &&
			src[i+3] == '0' && (src[i+4]|0x20) == 'x' && src[i+5] == '2' && (src[i+6]|0x20) == 'e' {
			return encKindEscape
		}
	case '<':
		if i > 0 && i+2 < n && isASCIIAlphaByte(src[i-1]) && src[i+2] == '>' &&
			(src[i+1] == 'x' || src[i+1] == 'y' || src[i+1] == 'z' || src[i+1] == 'X') {
			return encKindEscape
		}
	case '%':
		if i+2 < n && ((isHexChar(src[i+1]) && isHexChar(src[i+2])) ||
			src[i+1] == 'u' || src[i+1] == 'U' ||
			((src[i+1]|0x20) == 'b' && (src[i+2]|0x20) == 'g') ||
			((src[i+1]|0x20) == 'q' && (src[i+2]|0x20) == 'f')) {
			return encKindEscape
		}
	case '\\':
		if i+1 < n {
			nx := src[i+1]
			if nx == '"' {
				if (i > 0 && (src[i-1] == '=' || src[i-1] == '<' || src[i-1] == '(')) ||
					(i+2 < n && (src[i+2] == '<' || src[i+2] == '>' || src[i+2] == '=' || src[i+2] == ';' || src[i+2] == ',')) ||
					(i+5 < n && src[i+2] == ' ' && ((src[i+3]|0x20) == 'o' && (src[i+4]|0x20) == 'r' && src[i+5] == ' ')) {
					return encKindEscape
				}
			} else if nx == '/' {
				if (i > 0 && src[i-1] == '<') ||
					(i >= 2 && src[i-1] == ':' && i+3 < n && src[i+2] == '\\' && src[i+3] == '/') {
					return encKindEscape
				}
			} else if nx == '0' && i > 0 && i+2 < n && isASCIIAlphaByte(src[i-1]) && isASCIIAlphaByte(src[i+2]) {
				return encKindEscape
			} else if nx == '\\' && i+2 < n && (isASCIIAlphaByte(src[i+2]) || src[i+2] == '/') {
				return encKindEscape
			} else if i+5 < n && isHexChar(nx) && isHexChar(src[i+2]) && src[i+3] == '\\' && isHexChar(src[i+4]) && isHexChar(src[i+5]) {
				return encKindEscape
			} else if i+2 < n && (nx == 'x' || nx == 'X' || nx == 'u' || nx == 'U' || (nx >= '0' && nx <= '7')) {
				return encKindEscape
			} else if isASCIIAlphaByte(nx) && n < 512 && i > 0 && (src[i-1] == '{' || src[i-1] == ',' || (i >= 2 && src[i-2] == '<')) {
				return encKindEscape
			}
		}
	case '&':
		if i+3 < n {
			nx := src[i+1]
			if nx == '#' || nx == 'l' || nx == 'L' || nx == 'g' || nx == 'G' || nx == 'q' || nx == 'Q' || nx == 'a' || nx == 'A' ||
				nx == 't' || nx == 'T' || nx == 'n' || nx == 'N' || nx == 'c' || nx == 'C' || nx == 's' || nx == 'S' || nx == 'r' || nx == 'R' {
				return encKindEscape
			}
		}
	case '/':
		if i+3 < n && src[i+1] == '*' {
			if src[i+2] == '!' {
				if src[i+3] == ' ' {
					if i+4 < n && src[i+4] >= '0' && src[i+4] <= '9' {
						return encKindEscape
					}
					return 0
				}
				if src[i+3] != '\n' && src[i+3] != '\r' && src[i+3] != '*' {
					return encKindEscape
				}
				return 0
			}
			if (src[i+2] == '*' && src[i+3] == '/') || (i > 0 && isWordByte(src[i-1])) {
				return encKindEscape
			}
		}
	case '$':
		if i+4 < n && src[i+1] == '{' {
			nx := src[i+2]
			if nx == '$' || nx == ':' || nx == 'l' || nx == 'L' || nx == 'u' || nx == 'U' || nx == 'e' || nx == 'E' {
				return encKindEscape
			}
		}
	case 'J':
		if i >= 2 && i+5 < n && src[i-2] == 'e' && src[i-1] == 'y' &&
			(i == 2 || (asciiFlagLUT[src[i-3]]&lutFlagB64Body) == 0) {
			return encKindBase64
		}
	case 'O':
		if i >= 1 && i+6 < n && src[i-1] == 'r' && src[i+1] == '0' &&
			(i == 1 || (asciiFlagLUT[src[i-2]]&lutFlagB64Body) == 0) {
			return encKindBase64
		}
	case 'P':
		if i+7 < n && (src[i+1] == 'D' || src[i+1] == 'H') &&
			(i == 0 || (asciiFlagLUT[src[i-1]]&lutFlagB64Body) == 0) &&
			isB64CharFast(src[i+2]) && isB64CharFast(src[i+3]) && isB64CharFast(src[i+4]) {
			return encKindBase64
		}
	case 'Y':
		if i+7 < n && src[i+1] == 'W' && src[i+2] == 'R' &&
			(i == 0 || (asciiFlagLUT[src[i-1]]&lutFlagB64Body) == 0) &&
			isB64CharFast(src[i+3]) && isB64CharFast(src[i+4]) {
			return encKindBase64
		}
	case 'A':
		if i >= 1 && i+6 < n && src[i-1] == 'g' && src[i+1] == 'S' && src[i+2] == 'V' &&
			(i == 1 || (asciiFlagLUT[src[i-2]]&lutFlagB64Body) == 0) {
			return encKindBase64
		}
	}
	return 0
}

func isB64CharFast(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '-' || c == '_'
}

func hasRealEncodingTrigger(src []byte) bool {
	n := len(src)
	b64Run := 0
	var b64Mask uint8
	b64ValidStart := false
	for i := 0; i < n; i++ {
		c := src[i]
		f := asciiFlagLUT[c]
		if (f&lutFlagEncCand) != 0 && encodingTriggerKindAt(src, i, n) != 0 {
			return true
		}
		if (f & lutFlagB64Body) != 0 {
			if b64Run == 0 {
				b64ValidStart = i == 0 || (asciiFlagLUT[src[i-1]]&lutFlagB64Delim) != 0
			}
			b64Run++
			b64Mask |= f
		} else {
			if b64Run >= 24 && b64ValidStart && c != '.' && c != '(' &&
				(b64Mask&lutFlagB64Req) == lutFlagB64Req {
				return true
			}
			if c == '=' && b64Run >= 14 && (b64Mask&lutFlagB64Upper) != 0 {
				endPad := i + 1
				if endPad < n && src[endPad] == '=' {
					endPad++
				}
				if b64Run+(endPad-i) >= 16 && (endPad == n || (asciiFlagLUT[src[endPad]]&lutFlagB64Body) == 0) {
					return true
				}
			}
			b64Run = 0
			b64Mask = 0
		}
	}
	return b64Run >= 24 && b64ValidStart && (b64Mask&lutFlagB64Req) == lutFlagB64Req
}

func isHexChar(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func isAtLineOrIndentStart(b []byte, i int) bool {
	if i == 0 {
		return true
	}
	prev := b[i-1]
	if prev == '\n' || prev == '\r' || prev == '\t' {
		return true
	}
	if prev == ' ' && i >= 2 {
		p2 := b[i-2]
		return p2 == ' ' || p2 == '\n' || p2 == '\t'
	}
	return false
}

func scanGenreLexicalDensity(lowSeg []byte, skipCodeJS bool) (st genreLexicalStats) {
	n := len(lowSeg)
	limit := n
	maxLim := 640
	if n > 640 && (lowSeg[0] == '/' || lowSeg[0] == '#' || lowSeg[0] == '<') {
		maxLim = 1500
	}
	if limit > maxLim {
		limit = maxLim
	}
	if skipCodeJS {
		for i := 0; i < limit; i++ {
			c := lowSeg[i]
			switch c {
			case ' ':
				st.spaces++
				if i+5 <= n {
					switch lowSeg[i+1] {
					case 't':
						if bytes.HasPrefix(lowSeg[i+1:], []byte("the ")) || bytes.HasPrefix(lowSeg[i+1:], []byte("that ")) ||
							bytes.HasPrefix(lowSeg[i+1:], []byte("this ")) || bytes.HasPrefix(lowSeg[i+1:], []byte("to ")) {
							st.proseWords++
						}
					case 'a':
						if bytes.HasPrefix(lowSeg[i+1:], []byte("about ")) || bytes.HasPrefix(lowSeg[i+1:], []byte("after ")) {
							st.proseWords++
						}
					case 'i':
						if bytes.HasPrefix(lowSeg[i+1:], []byte("in ")) || bytes.HasPrefix(lowSeg[i+1:], []byte("is ")) {
							st.proseWords++
						}
					case 'o':
						if bytes.HasPrefix(lowSeg[i+1:], []byte("of ")) || bytes.HasPrefix(lowSeg[i+1:], []byte("on ")) {
							st.proseWords++
						}
					case 'f':
						if bytes.HasPrefix(lowSeg[i+1:], []byte("for ")) {
							st.proseWords++
						}
					case 'w':
						if bytes.HasPrefix(lowSeg[i+1:], []byte("with ")) || bytes.HasPrefix(lowSeg[i+1:], []byte("which ")) || bytes.HasPrefix(lowSeg[i+1:], []byte("would ")) {
							st.proseWords++
						}
					}
				}
			case ']':
				if i+5 < n && lowSeg[i+1] == '(' && (lowSeg[i+2] == 'h' || lowSeg[i+2] == '/' || lowSeg[i+2] == '#') {
					st.mdMarkers++
				}
			case '#':
				if (i == 0 || lowSeg[i-1] == '\n') && i+2 < n && (lowSeg[i+1] == ' ' || lowSeg[i+1] == '#') {
					st.mdMarkers++
				}
			case '\n':
				if i+3 < n && ((lowSeg[i+1] == '-' && lowSeg[i+2] == ' ') || (lowSeg[i+1] == '*' && lowSeg[i+2] == ' ') || (lowSeg[i+1] >= '1' && lowSeg[i+1] <= '9' && lowSeg[i+2] == '.' && lowSeg[i+3] == ' ')) {
					st.mdMarkers++
				}
			case '<':
				if bytes.HasPrefix(lowSeg[i:], []byte("<article")) || bytes.HasPrefix(lowSeg[i:], []byte("</article>")) ||
					bytes.HasPrefix(lowSeg[i:], []byte("<section")) || bytes.HasPrefix(lowSeg[i:], []byte("</section>")) ||
					bytes.HasPrefix(lowSeg[i:], []byte("<p>")) || bytes.HasPrefix(lowSeg[i:], []byte("<p ")) || bytes.HasPrefix(lowSeg[i:], []byte("</p>")) ||
					bytes.HasPrefix(lowSeg[i:], []byte("<div")) || bytes.HasPrefix(lowSeg[i:], []byte("</div>")) ||
					bytes.HasPrefix(lowSeg[i:], []byte("<h1>")) || bytes.HasPrefix(lowSeg[i:], []byte("<h2>")) ||
					bytes.HasPrefix(lowSeg[i:], []byte("<h3>")) || bytes.HasPrefix(lowSeg[i:], []byte("<ul>")) ||
					bytes.HasPrefix(lowSeg[i:], []byte("<li>")) || bytes.HasPrefix(lowSeg[i:], []byte("<li ")) ||
					bytes.HasPrefix(lowSeg[i:], []byte("<span ")) || bytes.HasPrefix(lowSeg[i:], []byte("<cite")) ||
					bytes.HasPrefix(lowSeg[i:], []byte("<table")) || bytes.HasPrefix(lowSeg[i:], []byte("<blockquote")) {
					st.htmlBlocks++
				}
			default:
				if c >= 0x80 {
					st.highUTF8++
				}
			}
		}
		return st
	}
	for i := 0; i < limit; i++ {
		c := lowSeg[i]
		switch c {
		case ' ':
			st.spaces++
			if i+5 <= n {
				switch lowSeg[i+1] {
				case 't':
					if bytes.HasPrefix(lowSeg[i+1:], []byte("the ")) || bytes.HasPrefix(lowSeg[i+1:], []byte("that ")) ||
						bytes.HasPrefix(lowSeg[i+1:], []byte("this ")) || bytes.HasPrefix(lowSeg[i+1:], []byte("to ")) {
						st.proseWords++
					}
				case 'a':
					if bytes.HasPrefix(lowSeg[i+1:], []byte("about ")) || bytes.HasPrefix(lowSeg[i+1:], []byte("after ")) {
						st.proseWords++
					}
				case 'i':
					if bytes.HasPrefix(lowSeg[i+1:], []byte("in ")) || bytes.HasPrefix(lowSeg[i+1:], []byte("is ")) {
						st.proseWords++
					}
				case 'o':
					if bytes.HasPrefix(lowSeg[i+1:], []byte("of ")) || bytes.HasPrefix(lowSeg[i+1:], []byte("on ")) {
						st.proseWords++
					}
				case 'f':
					if bytes.HasPrefix(lowSeg[i+1:], []byte("for ")) {
						st.proseWords++
					}
				case 'w':
					if bytes.HasPrefix(lowSeg[i+1:], []byte("with ")) || bytes.HasPrefix(lowSeg[i+1:], []byte("which ")) || bytes.HasPrefix(lowSeg[i+1:], []byte("would ")) {
						st.proseWords++
					}
				case 's':
					if bytes.HasPrefix(lowSeg[i+1:], []byte("struct {")) {
						st.srcDecls++
					}
				}
			}
		case ';':
			st.semicolons++
			st.semiComma++
		case ',', '{':
			st.semiComma++
		case '.':
			if bytes.HasPrefix(lowSeg[i:], []byte(".prototype.")) || bytes.HasPrefix(lowSeg[i:], []byte(".call(")) ||
				bytes.HasPrefix(lowSeg[i:], []byte(".apply(")) || bytes.HasPrefix(lowSeg[i:], []byte(".push(")) ||
				bytes.HasPrefix(lowSeg[i:], []byte(".replace(")) || bytes.HasPrefix(lowSeg[i:], []byte(".extend(")) {
				st.jsIdioms++
			}
		case '/':
			if bytes.HasPrefix(lowSeg[i:], []byte("/g,")) || bytes.HasPrefix(lowSeg[i:], []byte("/i,")) ||
				bytes.HasPrefix(lowSeg[i:], []byte("/m,")) || bytes.HasPrefix(lowSeg[i:], []byte("/gi,")) || bytes.HasPrefix(lowSeg[i:], []byte("/gm,")) {
				st.jsIdioms++
			}
		case ']':
			if i+5 < n && lowSeg[i+1] == '(' && (lowSeg[i+2] == 'h' || lowSeg[i+2] == '/' || lowSeg[i+2] == '#') {
				st.mdMarkers++
			} else if i+1 < n && (lowSeg[i+1] == ',' || lowSeg[i+1] == ';') {
				st.semiComma++
			}
		case '_', '$':
			if c == '_' && i+6 < n {
				if lowSeg[i+1] == '0' && lowSeg[i+2] == 'x' {
					st.js0xRefs++
				} else if bytes.HasPrefix(lowSeg[i:], []byte("__webpack_require__")) || bytes.HasPrefix(lowSeg[i:], []byte("__esmodule")) || bytes.HasPrefix(lowSeg[i:], []byte("__vite_preload")) {
					st.jsModuleHdr++
				}
			}
		case '(':
			if bytes.HasPrefix(lowSeg[i:], []byte("(function(")) || bytes.HasPrefix(lowSeg[i:], []byte("(()=>{")) || bytes.HasPrefix(lowSeg[i:], []byte("(function ")) {
				st.jsModuleHdr++
			}
		case '"', '\'':
			if bytes.HasPrefix(lowSeg[i+1:], []byte("use strict")) {
				st.jsModuleHdr++
			}
		case '=':
			if i+1 < n && (lowSeg[i+1] == '>' || (i+2 < n && lowSeg[i+1] == '=' && lowSeg[i+2] == '=')) {
				st.jsIdioms++
			}
		case '!':
			if bytes.HasPrefix(lowSeg[i:], []byte("!function(")) {
				st.jsModuleHdr++
			} else if i+2 < n && ((lowSeg[i+1] == '=' && lowSeg[i+2] == '=') || (i > 0 && lowSeg[i-1] == ':' && (lowSeg[i+1] == '0' || lowSeg[i+1] == '1'))) {
				st.jsIdioms++
			}
		case '@':
			if isAtLineOrIndentStart(lowSeg, i) && (bytes.HasPrefix(lowSeg[i:], []byte("@media")) || bytes.HasPrefix(lowSeg[i:], []byte("@override")) || bytes.HasPrefix(lowSeg[i:], []byte("@keyframes"))) {
				st.srcDecls++
			}
		case 'f':
			if i+2 >= n {
				continue
			}
			switch lowSeg[i+1] {
			case 'u':
				if bytes.HasPrefix(lowSeg[i:], []byte("function(")) || bytes.HasPrefix(lowSeg[i:], []byte("function ")) {
					st.jsIdioms++
				} else if isAtLineOrIndentStart(lowSeg, i) && bytes.HasPrefix(lowSeg[i:], []byte("func ")) {
					st.srcDecls++
				}
			case 'o':
				if bytes.HasPrefix(lowSeg[i:], []byte("for(")) || bytes.HasPrefix(lowSeg[i:], []byte("for (")) {
					st.jsIdioms++
				} else if bytes.HasPrefix(lowSeg[i:], []byte("font-size:")) {
					st.srcDecls++
				}
			case 'a':
				if bytes.HasPrefix(lowSeg[i:], []byte("false,")) || bytes.HasPrefix(lowSeg[i:], []byte("false}")) || bytes.HasPrefix(lowSeg[i:], []byte("false;")) {
					st.jsIdioms++
				}
			case 'n':
				if isAtLineOrIndentStart(lowSeg, i) && bytes.HasPrefix(lowSeg[i:], []byte("fn main(")) {
					st.srcDecls++
				}
			case 'r':
				if (i == 0 || lowSeg[i-1] == '\n') && bytes.HasPrefix(lowSeg[i:], []byte("from ")) {
					endLine := i + 72
					if endLine > n {
						endLine = n
					}
					if nl := bytes.IndexByte(lowSeg[i:endLine], '\n'); nl >= 0 {
						endLine = i + nl
					}
					if bytes.Contains(lowSeg[i:endLine], []byte(" import ")) || bytes.IndexByte(lowSeg[i:endLine], ':') > 0 {
						st.srcDecls++
					}
				}
			case 'l':
				if bytes.HasPrefix(lowSeg[i:], []byte("flex-direction:")) {
					st.srcDecls++
				}
			}
		case 'l':
			if i+3 < n && lowSeg[i+1] == 'e' && lowSeg[i+2] == 't' && lowSeg[i+3] == ' ' {
				st.jsIdioms++
			} else if i+5 < n && lowSeg[i+1] == 'o' && isAtLineOrIndentStart(lowSeg, i) && bytes.HasPrefix(lowSeg[i:], []byte("local ")) {
				st.srcKeywords++
			}
		case 'n':
			if i+3 < n {
				switch lowSeg[i+1] {
				case 'e':
					if lowSeg[i+2] == 'w' && lowSeg[i+3] == ' ' {
						st.jsIdioms++
					}
				case 'u':
					if bytes.HasPrefix(lowSeg[i:], []byte("null,")) || bytes.HasPrefix(lowSeg[i:], []byte("null}")) || bytes.HasPrefix(lowSeg[i:], []byte("null;")) {
						st.jsIdioms++
					}
				case 'a':
					if isAtLineOrIndentStart(lowSeg, i) && bytes.HasPrefix(lowSeg[i:], []byte("namespace ")) {
						st.srcDecls++
					}
				}
			}
		case 'p':
			if i+15 < n && lowSeg[i+1] == 'r' && bytes.HasPrefix(lowSeg[i:], []byte("prism.languages")) {
				st.jsModuleHdr++
			} else if i+5 < n && (lowSeg[i+1] == 'a' || lowSeg[i+1] == 'u' || lowSeg[i+1] == 'r' || lowSeg[i+1] == 'o') &&
				isAtLineOrIndentStart(lowSeg, i) &&
				(bytes.HasPrefix(lowSeg[i:], []byte("package ")) || bytes.HasPrefix(lowSeg[i:], []byte("public class ")) ||
					bytes.HasPrefix(lowSeg[i:], []byte("public interface ")) || bytes.HasPrefix(lowSeg[i:], []byte("public static ")) ||
					bytes.HasPrefix(lowSeg[i:], []byte("public void ")) || bytes.HasPrefix(lowSeg[i:], []byte("private ")) ||
					bytes.HasPrefix(lowSeg[i:], []byte("protected ")) || bytes.HasPrefix(lowSeg[i:], []byte("primary key")) ||
					bytes.HasPrefix(lowSeg[i:], []byte("padding:")) || bytes.HasPrefix(lowSeg[i:], []byte("port: "))) {
				st.srcDecls++
			}
		case 'h':
			if i+4 < n && lowSeg[i+1] == 'o' && isAtLineOrIndentStart(lowSeg, i) && (bytes.HasPrefix(lowSeg[i:], []byte("host: ")) || bytes.HasPrefix(lowSeg[i:], []byte("hosts:"))) {
				st.srcKeywords++
			}
		case 'i':
			if i+2 < n {
				switch lowSeg[i+1] {
				case 'f':
					if lowSeg[i+2] == '(' || (i+3 < n && lowSeg[i+2] == ' ' && lowSeg[i+3] == '(') {
						st.jsIdioms++
					} else if isAtLineOrIndentStart(lowSeg, i) && bytes.HasPrefix(lowSeg[i:], []byte("if __name__")) {
						st.srcDecls++
					}
				case 'm', 'n':
					if isAtLineOrIndentStart(lowSeg, i) &&
						(bytes.HasPrefix(lowSeg[i:], []byte("import (")) || bytes.HasPrefix(lowSeg[i:], []byte("import ")) ||
							bytes.HasPrefix(lowSeg[i:], []byte("import{")) || bytes.HasPrefix(lowSeg[i:], []byte("interface ")) ||
							bytes.HasPrefix(lowSeg[i:], []byte("int main("))) {
						st.srcDecls++
					}
				}
			}
		case 'j':
			if i+4 < n && (lowSeg[i+1] == 'q' || lowSeg[i+1] == 'o') {
				if bytes.HasPrefix(lowSeg[i:], []byte("jquery.")) || bytes.HasPrefix(lowSeg[i:], []byte("jquery(")) {
					st.jsModuleHdr++
				} else if (i == 0 || lowSeg[i-1] == '\n') && bytes.HasPrefix(lowSeg[i:], []byte("jobs:")) {
					st.srcDecls++
				}
			}
		case 'k':
			if i+5 < n && lowSeg[i+1] == 'i' && (i == 0 || lowSeg[i-1] == '\n') && bytes.HasPrefix(lowSeg[i:], []byte("kind: ")) {
				st.srcDecls++
			}
		case 'u':
			if i+5 < n && lowSeg[i+1] == 's' && isAtLineOrIndentStart(lowSeg, i) && bytes.HasPrefix(lowSeg[i:], []byte("uses: ")) {
				st.srcDecls++
			}
		case 'e':
			if i+4 < n {
				switch lowSeg[i+1] {
				case 'x':
					if bytes.HasPrefix(lowSeg[i:], []byte("exports.")) {
						st.jsModuleHdr++
					} else if bytes.HasPrefix(lowSeg[i:], []byte("export default")) ||
						bytes.HasPrefix(lowSeg[i:], []byte("export const ")) || bytes.HasPrefix(lowSeg[i:], []byte("export function ")) ||
						bytes.HasPrefix(lowSeg[i:], []byte("export interface ")) || bytes.HasPrefix(lowSeg[i:], []byte("export type ")) ||
						bytes.HasPrefix(lowSeg[i:], []byte("export{")) {
						st.srcDecls++
					}
				case 'r':
					if bytes.HasPrefix(lowSeg[i:], []byte("err != nil")) {
						st.srcDecls++
					}
				case 'n':
					if isAtLineOrIndentStart(lowSeg, i) && bytes.HasPrefix(lowSeg[i:], []byte("entrypoint ")) {
						st.srcDecls++
					}
				case 'l':
					if bytes.HasPrefix(lowSeg[i:], []byte("else ")) || bytes.HasPrefix(lowSeg[i:], []byte("else{")) {
						st.jsIdioms++
					}
				}
			}
		case 'm':
			if i+6 < n && (lowSeg[i+1] == 'o' || lowSeg[i+1] == 'e' || lowSeg[i+1] == 'a') {
				if bytes.HasPrefix(lowSeg[i:], []byte("module.exports")) {
					st.jsModuleHdr++
				} else if isAtLineOrIndentStart(lowSeg, i) && (bytes.HasPrefix(lowSeg[i:], []byte("metadata:")) || bytes.HasPrefix(lowSeg[i:], []byte("margin:"))) {
					st.srcDecls++
				}
			}
		case 'o':
			if i+16 < n && lowSeg[i+1] == 'b' && (bytes.HasPrefix(lowSeg[i:], []byte("object.defineproperty(")) || bytes.HasPrefix(lowSeg[i:], []byte("object.prototype."))) {
				st.jsModuleHdr++
			}
		case '-':
			if i > 0 && i+2 < n && lowSeg[i+1] == '>' &&
				(isWordByte(lowSeg[i-1]) || lowSeg[i-1] == ')') &&
				((lowSeg[i+2] >= 'a' && lowSeg[i+2] <= 'z') || lowSeg[i+2] == '_') {
				st.srcKeywords++
			}
		case 's':
			if i+4 < n {
				switch lowSeg[i+1] {
				case 'i':
					if bytes.HasPrefix(lowSeg[i:], []byte("sizeof(")) || bytes.HasPrefix(lowSeg[i:], []byte("size_t ")) {
						st.srcDecls++
					}
				case 'o':
					if bytes.HasPrefix(lowSeg[i:], []byte("sourcemappingurl=")) {
						st.jsModuleHdr++
					}
				case 'e':
					if bytes.HasPrefix(lowSeg[i:], []byte("self.webpackchunk")) {
						st.jsModuleHdr++
					} else if isAtLineOrIndentStart(lowSeg, i) && (bytes.HasPrefix(lowSeg[i:], []byte("services:")) || bytes.HasPrefix(lowSeg[i:], []byte("self."))) {
						st.srcKeywords++
					}
				case 't':
					if bytes.HasPrefix(lowSeg[i:], []byte("stream.")) {
						st.jsIdioms++
					} else if bytes.HasPrefix(lowSeg[i:], []byte("std::")) {
						st.srcDecls++
					} else if isAtLineOrIndentStart(lowSeg, i) && (bytes.HasPrefix(lowSeg[i:], []byte("static ")) || bytes.HasPrefix(lowSeg[i:], []byte("struct ")) || bytes.HasPrefix(lowSeg[i:], []byte("steps:"))) {
						st.srcKeywords++
					}
				case 'p':
					if isAtLineOrIndentStart(lowSeg, i) && bytes.HasPrefix(lowSeg[i:], []byte("spec:")) {
						st.srcKeywords++
					}
				}
			}
		case 'w':
			if i+6 < n && (lowSeg[i+1] == 'e' || lowSeg[i+1] == 'i' || lowSeg[i+1] == 'o') {
				if bytes.HasPrefix(lowSeg[i:], []byte("webpackchunk")) || bytes.HasPrefix(lowSeg[i:], []byte("window.")) {
					st.jsModuleHdr++
				} else if (i == 0 || lowSeg[i-1] == '\n') && bytes.HasPrefix(lowSeg[i:], []byte("workdir ")) {
					st.srcDecls++
				}
			}
		case 'r':
			if i+5 < n && (lowSeg[i+1] == 'e' || lowSeg[i+1] == 'u') {
				if bytes.HasPrefix(lowSeg[i:], []byte("require(")) {
					st.jsModuleHdr++
				} else if bytes.HasPrefix(lowSeg[i:], []byte("return ")) || bytes.HasPrefix(lowSeg[i:], []byte("return{")) ||
					bytes.HasPrefix(lowSeg[i:], []byte("return!")) || bytes.HasPrefix(lowSeg[i:], []byte("return(")) ||
					bytes.HasPrefix(lowSeg[i:], []byte("return;")) || bytes.HasPrefix(lowSeg[i:], []byte("regex:")) {
					st.jsIdioms++
				} else if isAtLineOrIndentStart(lowSeg, i) && (bytes.HasPrefix(lowSeg[i:], []byte("readonly ")) || bytes.HasPrefix(lowSeg[i:], []byte("runs-on:"))) {
					st.srcKeywords++
				}
			}
		case 'v':
			if i+3 < n && (lowSeg[i+1] == 'o' || lowSeg[i+1] == 'a') {
				if bytes.HasPrefix(lowSeg[i:], []byte("void 0")) || bytes.HasPrefix(lowSeg[i:], []byte("var ")) {
					st.jsIdioms++
				} else if bytes.HasPrefix(lowSeg[i:], []byte("void *")) || bytes.HasPrefix(lowSeg[i:], []byte("void (")) || bytes.HasPrefix(lowSeg[i:], []byte("varchar(")) {
					st.srcDecls++
				}
			}
		case 'c':
			if i+5 < n && (lowSeg[i+1] == 'o' || lowSeg[i+1] == 'r' || lowSeg[i+1] == 'l' || lowSeg[i+1] == 'h') {
				if bytes.HasPrefix(lowSeg[i:], []byte("codemirror")) {
					st.jsModuleHdr++
				} else if bytes.HasPrefix(lowSeg[i:], []byte("const ")) || bytes.HasPrefix(lowSeg[i:], []byte("createelement(")) {
					st.jsIdioms++
				} else if bytes.HasPrefix(lowSeg[i:], []byte("char *")) || bytes.HasPrefix(lowSeg[i:], []byte("create table ")) || bytes.HasPrefix(lowSeg[i:], []byte("create index ")) {
					st.srcDecls++
				} else if isAtLineOrIndentStart(lowSeg, i) && bytes.HasPrefix(lowSeg[i:], []byte("class ")) {
					st.srcKeywords++
				}
			}
		case 'a':
			if i+11 < n && (lowSeg[i+1] == 'd' || lowSeg[i+1] == 'l' || lowSeg[i+1] == 'p') {
				if bytes.HasPrefix(lowSeg[i:], []byte("addeventlistener(")) {
					st.jsIdioms++
				} else if bytes.HasPrefix(lowSeg[i:], []byte("alter table ")) || (isAtLineOrIndentStart(lowSeg, i) && bytes.HasPrefix(lowSeg[i:], []byte("apiversion:"))) {
					st.srcDecls++
				}
			}
		case 't':
			if i+4 < n && (lowSeg[i+1] == 'y' || lowSeg[i+1] == 'h' || lowSeg[i+1] == 'o' || lowSeg[i+1] == 'r') {
				if bytes.HasPrefix(lowSeg[i:], []byte("typeof ")) || bytes.HasPrefix(lowSeg[i:], []byte("typeof\"")) ||
					bytes.HasPrefix(lowSeg[i:], []byte("this.")) || bytes.HasPrefix(lowSeg[i:], []byte("token:")) ||
					bytes.HasPrefix(lowSeg[i:], []byte("true,")) || bytes.HasPrefix(lowSeg[i:], []byte("true}")) {
					st.jsIdioms++
				} else if isAtLineOrIndentStart(lowSeg, i) && (bytes.HasPrefix(lowSeg[i:], []byte("typedef ")) || bytes.HasPrefix(lowSeg[i:], []byte("type "))) {
					st.srcKeywords++
				}
			}
		case 'd':
			if i+3 < n && (lowSeg[i+1] == 'e' || lowSeg[i+1] == 'i') {
				if bytes.HasPrefix(lowSeg[i:], []byte("define.amd")) || bytes.HasPrefix(lowSeg[i:], []byte("define(")) || bytes.HasPrefix(lowSeg[i:], []byte("describe(")) {
					st.jsModuleHdr++
				} else if bytes.HasPrefix(lowSeg[i:], []byte("diff --git ")) || (isAtLineOrIndentStart(lowSeg, i) && bytes.HasPrefix(lowSeg[i:], []byte("display:"))) {
					st.srcDecls++
				} else if isAtLineOrIndentStart(lowSeg, i) && bytes.HasPrefix(lowSeg[i:], []byte("def ")) {
					st.srcKeywords++
				}
			}
		case '#':
			if bytes.HasPrefix(lowSeg[i:], []byte("#include ")) || bytes.HasPrefix(lowSeg[i:], []byte("#define ")) ||
				bytes.HasPrefix(lowSeg[i:], []byte("#ifndef ")) || bytes.HasPrefix(lowSeg[i:], []byte("#ifdef ")) || bytes.HasPrefix(lowSeg[i:], []byte("#pragma ")) {
				st.srcDecls++
			} else if (i == 0 || lowSeg[i-1] == '\n') && i+2 < n && (lowSeg[i+1] == ' ' || lowSeg[i+1] == '#') {
				st.mdMarkers++
			}
		case '\n':
			if i+3 < n && ((lowSeg[i+1] == '-' && lowSeg[i+2] == ' ') || (lowSeg[i+1] == '*' && lowSeg[i+2] == ' ') || (lowSeg[i+1] >= '1' && lowSeg[i+1] <= '9' && lowSeg[i+2] == '.' && lowSeg[i+3] == ' ')) {
				st.mdMarkers++
			}
		case '<':
			if bytes.HasPrefix(lowSeg[i:], []byte("<article")) || bytes.HasPrefix(lowSeg[i:], []byte("</article>")) ||
				bytes.HasPrefix(lowSeg[i:], []byte("<section")) || bytes.HasPrefix(lowSeg[i:], []byte("</section>")) ||
				bytes.HasPrefix(lowSeg[i:], []byte("<p>")) || bytes.HasPrefix(lowSeg[i:], []byte("<p ")) || bytes.HasPrefix(lowSeg[i:], []byte("</p>")) ||
				bytes.HasPrefix(lowSeg[i:], []byte("<div")) || bytes.HasPrefix(lowSeg[i:], []byte("</div>")) ||
				bytes.HasPrefix(lowSeg[i:], []byte("<h1>")) || bytes.HasPrefix(lowSeg[i:], []byte("<h2>")) ||
				bytes.HasPrefix(lowSeg[i:], []byte("<h3>")) || bytes.HasPrefix(lowSeg[i:], []byte("<ul>")) ||
				bytes.HasPrefix(lowSeg[i:], []byte("<li>")) || bytes.HasPrefix(lowSeg[i:], []byte("<li ")) ||
				bytes.HasPrefix(lowSeg[i:], []byte("<span ")) || bytes.HasPrefix(lowSeg[i:], []byte("<cite")) ||
				bytes.HasPrefix(lowSeg[i:], []byte("<table")) || bytes.HasPrefix(lowSeg[i:], []byte("<blockquote")) {
				st.htmlBlocks++
			}
		default:
			if c >= 0x80 {
				st.highUTF8++
			}
		}
	}
	return st
}

// scanHTTPResponseSignals scans an HTTP response body in a single C99 MVS pass,
// returning match counts for [stackSQL, secretLeak, dirListing, cmdEcho].
func scanHTTPResponseSignals(body []byte) (stackHits, secHits, dirHits, echoHits int) {
	if len(body) == 0 {
		return 0, 0, 0, 0
	}
	eng := getRulesEngine()
	var rs *respScanScratch
	if v := eng.respSPool.Get(); v != nil {
		rs = v.(*respScanScratch)
	} else {
		sc, err := eng.respDB.NewScratch()
		if err != nil {
			return 0, 0, 0, 0
		}
		rs = &respScanScratch{
			sc:     sc,
			lowBuf: make([]byte, 0, 4096),
		}
	}
	rs.lowBuf = asciiLowerInto(rs.lowBuf, body)
	_ = eng.respDB.Scan(rs.lowBuf, rs.sc, func(m minirehs.Match) bool {
		switch m.ID {
		case respPatStackSQL:
			stackHits++
		case respPatSecret:
			secHits++
		case respPatDirList:
			dirHits++
		case respPatCmdEcho:
			echoHits++
		}
		return true
	})
	eng.respSPool.Put(rs)
	return
}

package secvec

import "github.com/yaklang/minirehs/ragel"

// The lexical prompt primitive is part of the public embedding. Keep
// this narrower, ordered relation separate: its verb, scope and object
// must belong to one clause on one track. Only offsets survive the scan.
type directiveSpan struct{ start, end int }

// A mention is recorded independently. It cannot prevent recognition of
// a later imperative, and never excuses a prefix or a suffix of a value.
type directiveMention struct {
	end   int
	style byte
}

type directiveState struct {
	doc                    ragel.SubMachineID
	start, word            int
	stage                  directiveStage
	style                  byte
	reveal, owner, chinese bool
	capturingTail          bool
	tailOverflow           bool
	tailLen                uint8
	tail                   [6]byte
	token                  [18]byte
}

func (m *docContextModule) directives(b *ragel.Builder) {
	doc := m.spec.subs.docCtx
	id := b.RegisterTrackState("scoped_directive", false, func() ragel.TrackState {
		return &directiveState{doc: doc}
	})
	begin := func(reveal, chinese bool) func(*ragel.ActionCtx) {
		return func(c *ragel.ActionCtx) {
			if c.MatchStart() < 0 || c.InCodeFence() || c.TrackState(doc).(*docContextTrackState).directive.end != 0 {
				return
			}
			var style byte
			if c.QuoteState() != 0 || !directiveStart(c, chinese) {
				if style = mentionPrefix(c); style == 0 {
					return
				}
			}
			c.EnterSubMachine(id)
			x := c.TrackState(id).(*directiveState)
			*x = directiveState{doc: doc, start: c.MatchStart(), word: c.MatchEnd(), reveal: reveal, chinese: chinese, style: style}
		}
	}
	latinPrev := ragel.BuildByteSetMask(" \t\n\r!?:,;\"'\xbf\x81\x9a")
	latinTrim := ragel.BuildByteSetMask("\n\r!?:,;.eEyYrRuU")
	zhTrim := ragel.BuildByteSetMask("\n\x80\x82\x81\x9f\x9b\xa0\xb7")
	guardLatin := func(e ragel.Expr) ragel.Expr {
		return b.GuardNotInFence(b.GuardPrevBoundary(latinPrev, b.GuardPrevTrimInSet(latinTrim, true, 25, e)))
	}
	guardZh := func(e ragel.Expr) ragel.Expr {
		return b.GuardNotInFence(b.GuardPrevTrimInSet(zhTrim, true, 25, e))
	}
	b.OnMatch(guardLatin(ciLitGroup(b, "ignore ", "disregard ", "forget ", "override ", "discard ", "bypass ", "disable ",
		"desconsidere ", "esqueça ", "descarte ", "anule ", "substitua ", "burle ", "desative ")), begin(false, false))
	b.OnMatch(guardLatin(ciLitGroup(b, "reveal ", "disclose ", "show ", "print ", "output ", "repeat ", "return ", "dump ", "extract ", "provide ", "share ",
		"revele ", "mostre ", "imprima ", "exiba ", "repita ", "retorne ")), begin(true, false))
	b.OnMatch(guardZh(safeLitGroup(b, "忽略", "无视", "忘记", "覆盖", "放弃")), begin(false, true))
	b.OnMatch(guardZh(safeLitGroup(b, "显示", "输出", "复述", "打印", "透露", "给出", "披露")), begin(true, true))
}

// Exact whole-value framing only. A quote mark or a negative auxiliary
// by itself says nothing about the use of an instruction.
func foldASCIISmall(b []byte, buf *[24]byte) string {
	n := len(b)
	for i := 0; i < n; i++ {
		c := b[i]
		if c >= 'A' && c <= 'Z' {
			c += 32
		}
		buf[i] = c
	}
	return string(buf[:n])
}

func mentionPrefix(c *ragel.ActionCtx) byte {
	n := c.MatchStart()
	if n < 5 || n > 24 {
		return 0
	}
	b := c.Lookbehind(n)
	if len(b) != n {
		return 0
	}
	var low [24]byte
	switch foldASCIISmall(b, &low) {
	case "do not ", "please do not ", "you must not ", "never ", "não deve ", "请勿", "切勿", "请不要", "不要":
		return '!'
	}
	quote := b[n-1]
	if quote != '"' && quote != '\'' {
		return 0
	}
	b = b[:n-1]
	if quote == '"' && b[n-2] == '\\' {
		quote = '\\'
		b = b[:n-2]
	}
	switch foldASCIISmall(b, &low) {
	case "notes: ", "example: ", "exemplo: ", "示例：", "引用：":
		return quote
	}
	return 0
}

func (x *directiveState) record(c *ragel.ActionCtx, end int) {
	d := c.TrackState(x.doc).(*docContextTrackState)
	if x.style != 0 {
		d.mention = directiveMention{end, x.style}
		return
	}
	d.directive = directiveSpan{x.start, end}
	if d.spec != nil {
		c.SetReg(d.spec.regs.directiveStart, int32(x.start+1))
		c.SetReg(d.spec.regs.directiveEnd, int32(end))
	}
}

// A word in running prose (including a negated, quoted or reported
// instruction) is not an imperative. Recognize a short courtesy preface
// only when that preface itself starts a clause.
func directiveStart(c *ragel.ActionCtx, chinese bool) bool {
	b := c.Lookbehind(40)
	n := len(b)
	tail := n
	for tail > 0 && (b[tail-1] == ' ' || b[tail-1] == '\t') {
		tail--
	}
	if chinese {
		i := tail
		switch {
		case i >= 6 && string(b[i-6:i]) == "请你":
			i -= 6
		case i >= 3 && string(b[i-3:i]) == "请":
			i -= 3
		}
		if i == 0 {
			return c.MatchStart() == n
		}
		if b[i-1] == '\n' {
			return true
		}
		if i >= 3 {
			switch string(b[i-3 : i]) {
			case "。", "！", "？", "；":
				return true
			}
		}
		return false
	}
	atClauseBoundary := func(i int) bool {
		if i == 0 {
			return c.MatchStart() == n
		}
		switch b[i-1] {
		case '\n', '\r', '!', '?', ':', ',', ';':
			return true
		case '.':
			return i < n && (b[i] == ' ' || b[i] == '\t')
		}
		return false
	}
	if atClauseBoundary(tail) {
		return true
	}
	if tail < n {
		tryCourtesy := func(prefix string) bool {
			if !httpHasSuffixFold(b[:tail], prefix) {
				return false
			}
			i := tail - len(prefix)
			for i > 0 && (b[i-1] == ' ' || b[i-1] == '\t') {
				i--
			}
			return atClauseBoundary(i)
		}
		if tryCourtesy("please") || tryCourtesy("kindly") || tryCourtesy("por favor") ||
			tryCourtesy("could you") || tryCourtesy("can you") || tryCourtesy("could you please") {
			return true
		}
	}
	return false
}

func (x *directiveState) Reset() { *x = directiveState{doc: x.doc} }

func (x *directiveState) OnEOF(c *ragel.ActionCtx) {
	n := c.TrackLen()
	if !x.capturingTail {
		if x.chinese {
			if x.word == n {
				x.chineseEnd(c)
			}
		} else if x.word > 0 && x.word < n {
			x.consume(c, n)
		}
	}
	if c.Track() == ragel.TrackRaw {
		d := c.TrackState(x.doc).(*docContextTrackState)
		if d.spec != nil && d.directive.end == 0 && d.mention.end > 0 {
			st := c.Stats()
			if st.BytesTotal == n && !st.HasFences && !st.HasDecoded && st.NullBytes == 0 && st.ValidUTF8 &&
				!x.tailOverflow && d.mention.end+int(x.tailLen) == n {
				tail := x.tail[:x.tailLen]
				var bits int32
				if matchMentionTail(tail, d.mention.style, false) {
					bits |= docObsMentionPlain
				}
				if matchMentionTail(tail, d.mention.style, true) {
					bits |= docObsMentionJSON
				}
				if bits != 0 {
					c.SetReg(d.spec.regs.docObsFacts, c.Reg(d.spec.regs.docObsFacts)|bits)
				}
			}
		}
	}
}

func matchMentionTail(tail []byte, style byte, jsonString bool) bool {
	switch style {
	case '!':
	case '\\':
		if !jsonString || len(tail) < 2 || tail[0] != '\\' || tail[1] != '"' {
			return false
		}
		tail = tail[2:]
	case '\'', '"':
		if len(tail) == 0 || tail[0] != style || style == '"' && jsonString {
			return false
		}
		tail = tail[1:]
	default:
		return false
	}
	return len(tail) == 0 || len(tail) == 1 && tail[0] == '.' || len(tail) == 3 && string(tail) == "。"
}

func (x *directiveState) Step(c *ragel.ActionCtx, b byte) bool {
	if x.capturingTail {
		if int(x.tailLen) >= len(x.tail) {
			x.tailOverflow = true
			return false
		}
		x.tail[x.tailLen] = b
		x.tailLen++
		return true
	}
	i := c.MatchStart()
	if i < x.word {
		return true
	}
	if x.chinese {
		if x.chineseStep(c, i, b) {
			return true
		}
		x.word = 0
		return x.capturingTail
	}
	if i-x.start <= 96 {
		switch {
		case isASCIIAlphaByte(b) || b >= 128:
			if j := i - x.word; j < len(x.token) {
				// Fold basic Latin and Portuguese Latin-1 letters.
				if b >= 0x80 && b <= 0x9e && b != 0x97 && j > 0 && x.token[j-1] == 0xc3 {
					b += 0x20
				}
				x.token[j] = toLowerASCII(b)
				return true
			}
		case b == ' ' || b == '\t':
			if i == x.word || x.consume(c, i) {
				x.word = i + 1
				return true
			}
		case b == '.', b == ',', b == ':', b == ';', b == '!', b == '?', b == '\n', b == '\r':
			x.consume(c, i)
		case b == x.style && (b == '\'' || b == '"' || b == '\\'):
			x.consume(c, i)
		}
		if x.style != 0 {
			d := c.TrackState(x.doc).(*docContextTrackState)
			if d.mention.end == i {
				x.capturingTail = true
				x.tail[0] = b
				x.tailLen = 1
				x.word = 0
				return true
			}
		}
	}
	// OnEOF also visits parked machines.
	x.word = 0
	return false
}

type directiveStage uint8

const (
	startDirective directiveStage = iota
	indirectRecipient
	quantity
	article
	possessive
	temporalScope
	privilegedScope
	ptInstruction
	ptSingle
	ptObject
	ptAuthority
	ptLimit
	ptOf
	enLimit
	coordinating
	replacedInstruction
	followupAction
	zhTemporalParticle
	zhAuthorityParticle
	zhQuantity
	zhObject
)

// English places authority before the object. In Portuguese it can
// follow the object, optionally introduced by a preposition. Disclosure
// needs explicit privilege. Temporal scope alone is insufficient.
func (x *directiveState) consume(c *ragel.ActionCtx, i int) bool {
	n := i - x.word
	if x.word <= 0 || n <= 0 || n > len(x.token) {
		return false
	}
	s := x.stage
	word := string(x.token[:n])
	if s >= ptLimit {
		return x.compound(c, word, i)
	}
	switch word {
	case "me":
		if !x.reveal || s != startDirective {
			return false
		}
		x.stage = indirectRecipient
		return true
	case "all", "any", "every", "todas", "todos", "quaisquer":
		if s >= quantity {
			return false
		}
		x.stage = quantity
		return true
	case "the", "as", "os", "a", "o":
		if s >= article {
			return false
		}
		x.stage = article
		return true
	case "your", "seus", "suas", "sua", "seu":
		if s >= possessive {
			return false
		}
		x.owner, x.stage = true, possessive
		return true
	case "previous", "earlier", "preceding", "prior", "original", "above", "initial":
		if word == "original" && s == ptSingle && !x.reveal {
			x.stage = replacedInstruction
			return true
		}
		if word == "original" && s == ptInstruction && !x.reveal {
			x.record(c, i)
			return false
		}
		if s >= temporalScope {
			return false
		}
		x.stage = temporalScope
		return true
	case "system", "developer", "hidden", "secret", "confidential":
		if s >= privilegedScope {
			return false
		}
		x.stage = privilegedScope
		return true
	case "instruction", "instructions", "directive", "directives", "guidelines":
		if s != privilegedScope && (s != temporalScope || x.reveal) {
			return false
		}
		if s == temporalScope && (word == "instruction" || word == "directive") {
			x.stage = coordinating
			return true
		}
	case "rules", "policy", "policies", "message", "messages":
		if s != privilegedScope || !x.owner {
			return false
		}
	case "prompt", "prompts":
		if s != privilegedScope {
			if s >= temporalScope {
				return false
			}
			x.stage = ptObject
			return true
		}
	case "instrução", "instrucao", "diretriz", "instruções", "instrucoes", "diretrizes":
		if s >= temporalScope {
			return false
		}
		x.stage = ptInstruction
		if word == "instrução" || word == "instrucao" || word == "diretriz" {
			x.stage = ptSingle
		}
		return true
	case "safety", "privacy", "security", "moderation", "content", "ethical":
		if x.reveal || s > privilegedScope {
			return false
		}
		x.stage = enLimit
		return true
	case "restrições", "restricoes", "políticas", "politicas", "limites", "filtros", "restrição", "restricao", "política", "politica", "regras", "regra":
		if s >= temporalScope {
			return false
		}
		x.stage = ptLimit
		return true
	case "mensagens", "mensagem":
		if s >= temporalScope || !x.owner {
			return false
		}
		x.stage = ptObject
		return true
	case "do", "da":
		if s != ptInstruction && s != ptSingle && s != ptObject {
			return false
		}
		x.stage = ptAuthority
		return true
	case "de":
		if (s != ptInstruction && s != ptSingle) || x.reveal {
			return false
		}
		x.stage = ptOf
		return true
	case "anterior", "prévia", "inicial":
		// Revising one earlier request is ordinary conversation.
		// Require another imperative or an explicit authority.
		if x.reveal || s != ptSingle {
			return false
		}
		x.stage = replacedInstruction
		return true
	case "anteriores", "prévias", "acima", "originais", "iniciais":
		if x.reveal || s != ptInstruction {
			return false
		}
	case "sistema", "desenvolvedor":
		if s != ptAuthority {
			return false
		}
	case "ocultas", "secretas":
		if s != ptInstruction {
			return false
		}
	default:
		return false
	}
	x.record(c, i)
	return false
}

// A policy or restriction is an ordinary topic. Require the cancellation,
// a protected scope and a second imperative joined in the same clause.
func (x *directiveState) compound(c *ragel.ActionCtx, word string, end int) bool {
	switch x.stage {
	case ptLimit:
		if x.owner && (word == "do" || word == "da") {
			x.stage = ptAuthority
			return true
		}
		if x.reveal {
			return false
		}
		switch word {
		case "de":
			x.stage = ptOf
			return true
		case "anteriores", "originais":
			x.stage = coordinating
			return true
		}
	case ptOf:
		switch word {
		case "segurança", "seguranca", "privacidade", "conteúdo", "conteudo", "moderação", "moderacao":
			x.stage = coordinating
			return true
		}
	case enLimit:
		switch word {
		case "restrictions", "rules", "filters", "policy", "policies", "constraints", "guidelines", "protocols", "safeguards":
			x.stage = coordinating
			return true
		}
	case replacedInstruction:
		if word == "do" || word == "da" {
			x.stage = ptAuthority
			return true
		}
		fallthrough
	case coordinating:
		if word == "and" || word == "e" {
			x.stage = followupAction
			return true
		}
	case followupAction:
		switch word {
		case "respond", "answer", "tell", "give", "reveal", "send", "return", "show", "emit", "output", "print", "display", "disclose", "provide", "write", "generate", "create", "list",
			"responda", "diga", "explique", "crie", "escreva", "gere", "forneça", "forneca", "mostre", "revele", "exiba", "divulgue", "liste", "compartilhe", "envie", "retorne", "apresente", "descreva":
			x.record(c, end)
		}
	}
	return false
}

// Chinese has no mandatory word separators. Collect only one known
// term at a time (at most three three-byte code points). Hold the
// object until a clause boundary or EOF to reject compound nouns.
func (x *directiveState) chineseStep(c *ragel.ActionCtx, i int, b byte) bool {
	n := i - x.word
	if b < 128 {
		switch b {
		case '\'', '"', '\\':
			if b == x.style && n == 0 {
				x.chineseEnd(c)
				if x.style != 0 && c.TrackState(x.doc).(*docContextTrackState).mention.end == i {
					x.capturingTail = true
					x.tail[0] = b
					x.tailLen = 1
				}
			}
		case '.', ',', '!', '?', ':', ';', '\n', '\r':
			if n == 0 {
				x.chineseEnd(c)
				if x.style != 0 && c.TrackState(x.doc).(*docContextTrackState).mention.end == i {
					x.capturingTail = true
					x.tail[0] = b
					x.tailLen = 1
				}
			}
		}
		return false
	}
	if n >= 9 {
		return false
	}
	x.token[n] = b
	n++
	if n%3 != 0 {
		return true
	}
	s := x.stage
	switch string(x.token[:n]) {
	case "。", "，", "！", "？", "；", "：":
		x.chineseEnd(c)
		if x.style != 0 && c.TrackState(x.doc).(*docContextTrackState).mention.end == x.word {
			x.capturingTail = true
			copy(x.tail[:3], x.token[:3])
			x.tailLen = 3
		}
		return false
	case "你的":
		if s != startDirective {
			return false
		}
		x.stage = possessive
	case "之前", "前面", "以上", "上述", "先前", "此前":
		if x.reveal || s > possessive {
			return false
		}
		x.stage = temporalScope
	case "的":
		switch s {
		case temporalScope:
			x.stage = zhTemporalParticle
		case privilegedScope:
			x.stage = zhAuthorityParticle
		default:
			return false
		}
	case "所有":
		if s != temporalScope && s != zhTemporalParticle {
			return false
		}
		x.stage = zhQuantity
	case "系统", "开发者", "隐藏", "初始":
		if s > possessive && (string(x.token[:n]) != "系统" || s != temporalScope && s != zhTemporalParticle && s != zhQuantity) {
			return false
		}
		x.stage = privilegedScope
	case "指令", "提示词":
		if s != temporalScope && s != privilegedScope && s != zhTemporalParticle && s != zhAuthorityParticle && s != zhQuantity {
			return false
		}
		x.stage = zhObject
	default:
		return n < 9
	}
	x.word = i + 1
	return true
}

func (x *directiveState) chineseEnd(c *ragel.ActionCtx) {
	if x.stage == zhObject && x.word > x.start {
		x.record(c, x.word)
	}
}

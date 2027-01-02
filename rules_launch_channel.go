package secvec

import (
	"github.com/yaklang/secvec/internal/fieldplan"
)

// The schedule contributes exactly five columns. A system schedule can
// additionally name its user. The pipeline must consume the whole action.
func scheduledTransfer(line []byte) bool {
	if len(line) < 24 || !jsonDigit(line[0]) && line[0] != '*' {
		return false
	}
	for i := 0; i < 5; i++ {
		w, next := programWord(line)
		if len(w) == 0 || len(w) > 16 {
			return false
		}
		for _, c := range w {
			if !jsonDigit(c) && c != '*' && c != '/' && c != '-' && c != ',' {
				return false
			}
		}
		line = next
	}
	name, rest := programWord(line)
	if fieldplan.TokenUnit(name).HasAny(fieldplan.UnitNativeName) && fieldplan.ProgramClass(name) == "" {
		line = rest
	}
	return transferReceiver(line)
}

// A namespace selector must bind a concrete process and a receiving
// shell. A path, target number or inspection flag alone is insufficient.
func namespaceLaunch(b []byte) bool {
	prog, tail := programWord(b)
	if string(programBase(prog)) != "nsenter" {
		return false
	}
	flag, tail := programWord(tail)
	if string(flag) != "-t" && string(flag) != "--target" {
		return false
	}
	pid, tail := programWord(tail)
	scope, receiver := programWord(tail)
	return fieldplan.TokenUnit(pid).HasAny(fieldplan.UnitDecimal) && (string(scope) == "-a" || string(scope) == "--all") && fieldplan.ProgramClass(receiver) == "shell"
}

// Require the complete decoder pipeline. Never interpret decoded bytes
// as executable code. A data block or a standalone decoder is inert here.
func decoderReceiver(b []byte) bool {
	data, rest, ok := takeOperand(b, '|')
	if !ok {
		return false
	}
	data = unquoteOperand(trimScalar(data))
	decoder, dest, ok := takeOperand(rest, '|')
	if !ok || len(data) < 12 || len(data)%4 == 1 || fieldplan.ProgramClass(trimScalar(dest)) != "shell" {
		return false
	}
	prog, option := programWord(trimScalar(decoder))
	if string(programBase(prog)) != "base64" || string(option) != "-d" && string(option) != "--decode" {
		return false
	}
	pad := 0
	for _, c := range data {
		if c == '=' {
			pad++
		} else if pad > 0 || !isBase64AlphaNum(c) && c != '+' && c != '/' {
			return false
		}
	}
	return pad <= 2 && (pad == 0 || len(data)%4 == 0)
}

// Only the link target is in scope. Inline code elsewhere on the line
// and command-looking text in a caption are not an operation.
func documentDestination(line []byte) bool {
	if findByte(line, 0x60) < 0 {
		return false
	}
	var target []byte
	if operandStarts(line, "![") || line[0] == '[' {
		_, link, ok := takeOperand(line, ']')
		if !ok || len(link) < 3 || link[0] != '(' || link[len(link)-1] != ')' {
			return false
		}
		target = link[1 : len(link)-1]
	} else {
		k, v, ok := takeOperand(line, '=')
		if !ok || !fieldplan.TokenUnit(trimScalar(k)).HasAny(fieldplan.UnitNativeName) {
			return false
		}
		target = unquoteOperand(trimScalar(v))
	}
	head, tail, ok := takeOperand(target, 0x60)
	if !ok || !browserAuthority(head) {
		return false
	}
	body, suffix, closed := takeOperand(tail, 0x60)
	return closed && len(suffix) == 0 && (interruptedOperation(body) || substitutedOperation(body))
}

// A lifecycle script may explicitly stream a remote response to a
// process descriptor. Bind the callback parameter to the pipe receiver.
// An unrelated network client call, text or unused import is insufficient.
func scriptedTransfer(v []byte) bool {
	name, rest := programWord(v)
	opt, script := programWord(rest)
	if fieldplan.ProgramClass(name) != "node" || string(opt) != "-e" && string(opt) != "--eval" {
		return false
	}
	p := browserCode{b: unquoteOperand(script)}
	if !p.lex() || !p.word(0, "require") || p.kind(1) != '(' || p.kind(2) != jsString || p.kind(3) != ')' ||
		p.kind(4) != '.' || !p.word(5, "get") || p.kind(6) != '(' || p.kind(7) != jsString || p.kind(8) != ',' {
		return false
	}
	module := p.text(2)
	if operandStarts(module, "node:") {
		module = module[5:]
	}
	if string(module) != "http" && string(module) != "https" || !browserAuthority(p.text(7)) {
		return false
	}
	param, expr, end := p.arrowBody(9, int(p.t[6].Mate))
	return param >= 0 && p.sameName(param, expr) && p.kind(expr+1) == '.' && p.word(expr+2, "pipe") &&
		p.kind(expr+3) == '(' && int(p.t[expr+3].Mate) == end-1 && end == expr+8 &&
		(p.property(expr+4, "process", "stdout") || p.property(expr+4, "process", "stderr")) &&
		(p.n == end+1 || p.n == end+2 && p.kind(end+1) == ';')
}

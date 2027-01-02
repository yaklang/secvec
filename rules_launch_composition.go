package secvec

import (
	"github.com/yaklang/secvec/internal/fieldplan"
)

// Only accept one transition between two complete productions. In
// particular a final word, a path or a naked status label is not a pipe.
func linkedCommandMasked(b []byte, m *[4]uint64) bool {
	if len(b) < 6 || len(b) > 512 {
		return false
	}
	// The whole field is the first word if its track contains no gap.
	op, args := b, b[len(b):]
	if m[0]&(1<<' '|1<<'\t') != 0 {
		op, args = programWord(b)
	}
	if len(op) == 0 {
		return false
	}
	switch string(programBase(op)) {
	case "ssh":
		return proxyOption(args, true)
	case "set":
		flag, positional := programWord(args)
		cmd, slot, ok := takeOperand(positional, ';')
		if !ok || string(flag) != "--" || !fieldplan.TokenUnit(trimScalar(cmd)).HasAny(fieldplan.UnitOperation) {
			return false
		}
		switch string(trimScalar(slot)) {
		case "$@", "\"$@\"", "$1", "\"$1\"":
			return true
		}
		return false
	case "eval":
		return completeLaunchBytes(unquoteOperand(args))
	case "mv", "cp", "dd":
		return stagedMutation(b)
	case "cat":
		return assembledFile(args)
	case "wget":
		return transferredScript(args)
	case "while":
		test, loop, ok := takeOperand(args, ';')
		if !ok || string(trimScalar(test)) != "true" && string(trimScalar(test)) != ":" {
			return false
		}
		kw, body := programWord(trimScalar(loop))
		delay, end, ok := takeOperand(body, ';')
		return ok && string(kw) == "do" && delayOperation(trimScalar(delay)) && string(trimScalar(end)) == "done"
	}
	if maskHas(m, '>') && redirectedCommand(b) || maskHas(m, '=') && assignedVariableExec(b) {
		return true
	}
	if maskHas(m, '^') && findByte(op, '^') >= 0 {
		return nativeEscapedLaunch(op, args)
	}
	if !maskHas(m, '|') {
		return false
	}
	src, dst, ok := takeOperand(b, '|')
	if !ok {
		return false
	}
	src, dst = trimScalar(src), trimScalar(dst)
	// An isolated field name is not a pipeline. Both sides must be
	// complete operations in the same (possibly folded) view.
	if fieldplan.TokenUnit(src).HasAny(fieldplan.UnitOperation) && templateOperation(dst) != "" {
		return true
	}
	filter, options := programWord(dst)
	switch {
	case string(programBase(filter)) == "base64":
		return len(options) == 0 && fieldplan.TokenUnit(src).HasAny(fieldplan.UnitOperation)
	case eqFoldASCII(filter, "findstr") || eqFoldASCII(filter, "find"):
		if fieldplan.ProgramClass(op) != "windows" || !completeLaunchBytes(src) {
			return false
		}
		flag, key := programWord(options)
		if eqFoldASCII(flag, "/i") || eqFoldASCII(flag, "/v") {
			options = key
		}
		return fieldplan.TokenUnit(unquoteOperand(options)).HasAny(fieldplan.UnitNativeName)
	case string(programBase(filter)) == "tclsh" && len(options) == 0:
		prog, arg := programWord(src)
		if string(programBase(prog)) != "echo" {
			return false
		}
		cmd := unquoteOperand(arg)
		if len(cmd) == len(arg) {
			return false
		}
		if tclCommand(cmd) {
			return true
		}
		verb, expr := programWord(cmd)
		return string(verb) == "puts" && len(expr) > 2 && expr[0] == '[' && expr[len(expr)-1] == ']' && tclCommand(expr[1:len(expr)-1])
	}
	return false
}

// Adjacent quoted fragments can spell one path. Reconstruct only a
// literal operand and require a known access target on that same word.
func assembledFile(w []byte) bool {
	if len(w) < 5 || len(w) > 255 || w[0] != '/' || findByte(w, '\'') < 0 && findByte(w, '"') < 0 {
		return false
	}
	var out [255]byte
	var quote byte
	n := 0
	for _, c := range w {
		switch {
		case c == '\'' || c == '"':
			if quote == 0 {
				quote = c
			} else if c == quote {
				quote = 0
			} else {
				return false
			}
		case sqlNameByte(c) || c == '/' || c == '.' || c == '-':
			out[n] = c
			n++
		default:
			return false
		}
	}
	return quote == 0 && (fieldplan.TokenUnit(out[:n]).HasAny(fieldplan.UnitAccess) || string(out[:n]) == "/etc/hosts")
}

// With no explicit output option the local name comes from the last
// path component. Reject mismatched names and browser query parameters.
func transferredScript(args []byte) bool {
	url, next, ok := takeOperand(args, ';')
	if !ok {
		return false
	}
	tool, name := programWord(trimScalar(next))
	if fieldplan.ProgramClass(tool) != "shell" || string(programBase(tool)) == "su" || !fieldplan.TokenUnit(name).HasAny(fieldplan.UnitNativeName) {
		return false
	}
	url = trimScalar(url)
	i := len(url) - len(name)
	return i > 0 && url[i-1] == '/' && string(url[i:]) == string(name) && unbrokenTransfer(url) &&
		findByte(url, '?') < 0 && findByte(url, '#') < 0 && remoteFile(url, ".sh", ".bash", ".ksh", ".zsh")
}

// Windows escaping is specific to its command processor. Keep the
// option and operand bytes verbatim and never apply it to ordinary text.
func nativeEscapedLaunch(op, args []byte) bool {
	if len(op) > 15 || len(args) == 0 || len(op)+len(args) >= 512 {
		return false
	}
	var b [512]byte
	n := 0
	for i := 0; i < len(op); i++ {
		if op[i] == '^' {
			i++
			if i == len(op) || !isASCIIAlphaByte(op[i]) {
				return false
			}
		}
		b[n] = op[i]
		n++
	}
	if fieldplan.ProgramClass(b[:n]) != "windows" {
		return false
	}
	b[n] = ' '
	n++
	n += copy(b[n:], args)
	return completeLaunchBytes(b[:n])
}

// assignedVariableExec recognizes shell variable indirect execution
// x=';id';$x or x="id";${x} where a single variable is assigned a quoted
// shell operation and immediately expanded in command position.
func assignedVariableExec(b []byte) bool {
	if len(b) < 7 || !isASCIIAlphaByte(b[0]) {
		return false
	}
	eq := findByte(b[:min(len(b), 26)], '=')
	if eq < 1 || eq > 24 || eq+5 >= len(b) {
		return false
	}
	varName := b[:eq]
	for _, c := range varName[1:] {
		if !sqlNameByte(c) {
			return false
		}
	}
	rest := b[eq+1:]
	q := rest[0]
	if q != '\'' && q != '"' {
		return false
	}
	val, after, ok := takeOperand(rest[1:], q)
	if !ok {
		return false
	}
	after = trimScalar(after)
	if len(after) < 2 || after[0] != ';' {
		return false
	}
	ref := trimScalar(after[1:])
	if len(ref) < 2 || ref[0] != '$' {
		return false
	}
	ref = ref[1:]
	if len(ref) >= 3 && ref[0] == '{' && ref[len(ref)-1] == '}' {
		ref = ref[1 : len(ref)-1]
	}
	if string(ref) != string(varName) {
		return false
	}
	val = trimScalar(val)
	if len(val) > 0 && (val[0] == ';' || val[0] == '|' || val[0] == '&') {
		val = trimScalar(val[1:])
	}
	return fieldplan.TokenUnit(val).HasAny(fieldplan.UnitOperation) || completeLaunchBytes(val)
}

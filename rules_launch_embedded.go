package secvec

import "github.com/yaklang/secvec/internal/fieldplan"

// The carrier grammar must yield a single invocation. Never search a
// title, a SQL data literal or an arbitrary record for an executable.
func embeddedOperation(b []byte) bool {
	if len(b) < 6 || len(b) > 512 {
		return false
	}
	switch asciiLowerLUT[b[0]] {
	case '\\':
		return typesetOperation(b)
	case 's':
		s := sqlScalarReader{p: b}
		if !s.take("select") || !(s.take("system") || s.take("exec") || s.take("sys_exec") || s.take("sys_eval")) || !s.take("(") {
			return false
		}
		arg, ok := s.literal()
		if !ok || !s.take(")") {
			return false
		}
		s.take(";")
		return len(trimScalar(s.p)) == 0 && substitutedOperation(arg)
	case 'h':
		if len(b) < 12 || b[len(b)-1] != '#' || !browserAuthority(b) {
			return false
		}
		_, query, ok := takeOperand(b, '?')
		if !ok {
			return false
		}
		key, value, ok := takeOperand(query, '=')
		return ok && fieldplan.TokenUnit(key).HasAny(fieldplan.UnitVariable) && quotedOperation(value)
	}
	return false
}

// A closed status query between an opening interruption and a terminal
// comment is distinct from a quoted title or a list of column names.
func quotedOperation(value []byte) bool {
	if len(value) < 6 || len(value) > 192 || value[len(value)-1] != '#' || !trimWSLUT[value[len(value)-2]] {
		return false
	}
	head, cmd, ok := takeOperand(value[:len(value)-1], ';')
	head = trimScalar(head)
	if !ok || len(head) == 0 || head[len(head)-1] != '\'' && head[len(head)-1] != '"' {
		return false
	}
	head = head[:len(head)-1]
	if len(head) != 0 && !fieldplan.TokenUnit(head).HasAny(fieldplan.UnitNativeName|fieldplan.UnitDecimal) {
		return false
	}
	cmd = trimScalar(cmd)
	if len(cmd) > 0 && cmd[len(cmd)-1] == ';' {
		cmd = trimScalar(cmd[:len(cmd)-1])
	}
	return substitutedOperation(cmd)
}

func typesetOperation(b []byte) bool {
	if len(b) < 10 || b[len(b)-1] != '}' {
		return false
	}
	macro, arg, ok := takeOperand(b[:len(b)-1], '{')
	if !ok {
		return false
	}
	arg = trimScalar(arg)
	switch string(macro) {
	case "\\write18", "\\immediate\\write18":
		return substitutedOperation(arg)
	case "\\input":
		return len(arg) > 1 && arg[0] == '|' && substitutedOperation(unquoteOperand(trimScalar(arg[1:])))
	}
	return false
}

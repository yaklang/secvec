package vecplan

import "github.com/yaklang/minirehs/ragel"

func InterruptedOperand(s *ragel.OperandSummary) bool {
	if !s.Complete() || s.Count < 2 || s.Tokens[0].Start != 0 {
		return false
	}
	last := s.Tokens[s.Count-1]
	return last.Joined == argInterrupted && last.JoinStart == 1 && last.End == s.Syntax.Processed
}

func (q *ArgumentRelations) inside(s *ragel.OperandSummary) bool {
	return q.valid && q.n > 0 && s.Tokens[0].Start == 0 && s.Tokens[q.n-1].End == s.Syntax.Processed
}
func (q *ArgumentRelations) singleCall(s *ragel.OperandSummary, i, end int) bool {
	if i < 0 || i+3 > end || q.at(i) < argName || q.at(i+1) != '(' || end > q.n {
		return false
	}
	return int(s.Tokens[i+1].Mate) == end
}

// An element-derived key only binds a lookup whose identifier has the
// same case-sensitive identity on this spelling. An edited identifier
// cannot become identical merely because a delimiter was decoded.
func ElementOperand(s *ragel.OperandSummary) bool {
	q := eventRelations(s)
	if !q.inside(s) || !q.is(0, argName, '=', '<') || !q.is(4, '>', argDialog, '<', '/') || !q.is(9, '>', ';') {
		return false
	}
	if q.at(11) < argName || !q.is(12, '[', argName, ']', '(') || !q.compact(0, 16) {
		return false
	}
	t := &s.Tokens
	if !t[3].ShortWord || t[3].Identity == 0 || t[3].Identity != t[8].Identity ||
		t[0].Identity == 0 || t[0].Identity != t[13].Identity || !t[0].Unedited || !t[13].Unedited {
		return false
	}
	end := q.n
	if q.at(end-1) == ';' {
		end--
	}
	return int(t[15].Mate) == end && end >= 17
}

func WrappedOperand(s *ragel.OperandSummary) (call, owner, parent bool) {
	q := eventRelations(s)
	if !q.inside(s) {
		return
	}
	if q.n == 5 && q.is(0, '<', '<', '/') && s.Tokens[3].ShortWord && q.at(4) == '>' && q.compact(0, q.n) {
		return false, true, true
	}
	// Paired name references must refer to the first owner, even when a
	// later entry has the same lexical category.
	if q.n < 5 || s.Tokens[4].Identity == 0 {
		return
	}
	id := s.Tokens[4].Identity
	count := 0
	for i := 0; i < q.n; i++ {
		if s.Tokens[i].Identity == id && s.Tokens[i].ShortWord {
			q.roles[i] = argOwner
			count++
		}
	}
	return count >= 3 && q.Wrapped(), count > 0, count >= 2
}

func FragmentOperand(s *ragel.OperandSummary) bool {
	q := eventRelations(s)
	if !q.inside(s) {
		return false
	}
	var i, end int
	switch {
	case q.at(0) == '[' && q.at(q.n-1) == ']' && q.at(1) >= argName && q.is(2, '=', argDynamic):
		i, end = 3, q.n-1
	case q.at(0) >= argName && q.at(1) == ':' && q.at(q.n-1) == '>':
		end = q.n - 1
		for i = 2; i < end; i++ {
			t := s.Tokens[i]
			if t.JoinStart == 3 && t.Joined == argDynamic {
				break
			}
		}
	default:
		return false
	}
	if !q.singleCall(s, i, end) || q.at(i+2) != argDialog {
		return false
	}
	return q.singleCall(s, i+2, end-1)
}

func (q *ArgumentRelations) command(i, end int) bool {
	if i >= end || !q.separated[i] && i > 0 && !q.quote(i-1) {
		return false
	}
	switch q.at(i) {
	case argStatus:
		return end == i+1
	case argOutput:
		if i+1 >= end || !q.separated[i+1] || end-i > 16 {
			return false
		}
		if q.quote(i + 1) {
			return end >= i+4 && q.at(end-1) == q.at(i+1)
		}
		for k := i + 1; k < end; k++ {
			if q.at(k) < argName {
				return false
			}
		}
		return true
	}
	return false
}

// An interpreter option belongs to the adjacent option letter. A glued
// program name, a second line or a detached option cannot change owner.
func ExecutionOperand(s *ragel.OperandSummary) (command, launch bool) {
	q := eventRelations(s)
	if !q.inside(s) {
		return
	}
	i, end := 0, q.n
	if q.at(end-1) == '\n' {
		end--
		if q.at(end-1) == '\r' {
			end--
		}
	}
	for q.at(i) == argPrefix {
		i++
		if i >= end || !q.separated[i] {
			return
		}
	}
	switch {
	case q.at(i) == argInterpreter:
		i++
	case q.is(i, '$', argShellVar) && q.compact(i+1, i+2):
		i += 2
	case q.is(i, '$', '{', argShellVar, '}') && q.compact(i+1, i+4):
		i += 4
	case q.is(0, '(', ')', '{'):
		close := int(s.Tokens[2].Mate) - 1
		if !q.compact(0, 2) || close <= 3 || q.at(close-1) != ';' || s.Syntax.Newlines != 0 {
			return
		}
		k := close + 1
		if q.at(k) == ';' {
			return q.command(k+1, q.n), false
		}
		if q.at(k) == '>' && q.at(k+1) == argName && !q.separated[k+1] {
			k += 2
		}
		if q.at(k) != '{' || int(s.Tokens[k].Mate) != q.n {
			return
		}
		k++
		seen := false
		for k < q.n-1 {
			last := k
			for last < q.n-1 && q.at(last) != ';' {
				last++
			}
			if last == q.n-1 || !q.command(k, last) {
				return
			}
			seen = true
			k = last + 1
		}
		return seen, false
	default:
		return
	}
	if !q.is(i, '-', argOption) || !q.separated[i] || q.separated[i+1] || s.Tokens[i+1].Upper || i+2 >= end || !q.separated[i+2] {
		return
	}
	i += 2
	if q.quote(i) && q.at(end-1) == q.at(i) {
		return end == q.n && q.command(i+1, end-1), false
	}
	return false, q.command(i, end)
}

func ServerOperands(s *ragel.OperandSummary) (bound string, dynamic, script bool) {
	q := eventRelations(s)
	end := q.n
	for end > 0 && (q.at(end-1) == '\r' || q.at(end-1) == '\n') {
		end--
	}
	if !q.inside(s) || end < 6 || !q.is(0, '<', '?') || !q.compact(0, 3) || !q.is(end-2, '?', '>') || q.separated[end-1] {
		return
	}
	if q.at(2) == '=' {
		return "", false, q.at(3) == '$' && s.Tokens[4].Name && !q.separated[4] && q.at(5) == '[' && int(s.Tokens[5].Mate) == end-2 && (end == 10 && s.Tokens[6].Name || end == 12 && q.quote(6) && s.Tokens[7].Name && q.at(8) == q.at(6))
	}
	if q.at(2) != argServer || q.at(end-3) != ';' {
		return
	}
	if q.at(3) == argImport {
		return "", false, q.singleCall(s, 3, end-3)
	}
	if q.at(3) != '$' && q.at(3) != '\r' && q.at(3) != '\n' {
		return
	}
	if q.at(3) == '$' && q.is(5, '=', 96) && q.at(end-4) == 96 && q.separated[3] {
		return "", false, true
	}
	v := s.Folded
	if v.Value == "" || v.Close != end-4 || v.Target < 3 || !q.is(v.Target, '$') {
		return
	}
	return v.Value, v.Class == argEffect, false
}

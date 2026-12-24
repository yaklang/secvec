//go:build secvec_morpheme_gen

package secvec

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"go/format"
	"math"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/yaklang/secvec/morpheme"
)

// The generator has no corpus path, labels file, holdout or network input.
// Use only the built-in training partition. Contrast examples retain the
// parent group and are produced only after the split.
func authorizedContrasts() ([]AuthorizedMorphemeSample, int) {
	train, _ := BuildAuthorizedMorphemeTrainingSamples()
	n := len(train)
	w := morpheme.NewWorkspace()
	var prose, words, nums, callees, tuples, labels, heads [][]byte
	for _, s := range train {
		if s.Label == ClassSQLi && s.IsAttack {
			w.Scan(s.Payload, morpheme.DefaultConfig())
			for _, a := range w.PrimaryAtoms() {
				if a.Roles&morpheme.RoleProjection != 0 && a.Transform == 0 {
					heads = append(heads, s.Payload[a.RawStart:a.RawEnd])
					break
				}
			}
		}
		if s.Label == ClassCMDi && s.IsAttack {
			w.Scan(s.Payload, morpheme.DefaultConfig())
			for _, a := range w.PrimaryAtoms() {
				if a.Flags&morpheme.AtomFlagOctetTuple != 0 {
					tuples = append(tuples, s.Payload[a.RawStart:a.RawEnd])
				}
			}
		}
		if s.Label == ClassCodeWebShell && s.IsAttack {
			w.Scan(s.Payload, morpheme.DefaultConfig())
			a := w.PrimaryAtoms()
			for i := 1; i < len(a); i++ {
				if a[i].Roles&morpheme.RoleParenOpen != 0 && a[i-1].IsIdentifierLike() {
					name := s.Payload[a[i-1].RawStart:a[i-1].RawEnd]
					switch string(name) {
					case "exec", "shell_exec", "passthru", "system":
						callees = append(callees, name)
					}
				}
			}
		}
		if s.IsAttack {
			continue
		}
		w.Scan(s.Payload, morpheme.DefaultConfig())
		switch s.Label {
		case ClassBenignNaturalText:
			if len(w.EffectiveIslands()) == 0 {
				prose = append(prose, s.Payload)
			}
		case ClassBenignAlphaIdent:
			if scalarNotation(w) == notationName {
				words = append(words, s.Payload)
				if a := w.PrimaryAtoms(); len(a) == 1 && a[0].Flags&morpheme.AtomFlagAlphaNumeric != 0 && len(s.Payload) > 1 {
					labels = append(labels, s.Payload)
				}
			}
		case ClassBenignNumeric:
			a := w.PrimaryAtoms()
			if len(a) == 1 && a[0].Kind == morpheme.AtomInteger {
				nums = append(nums, s.Payload)
			}
		}
	}
	for i, s := range train[:n] {
		switch s.Label {
		case ClassSQLi, ClassXSS, ClassCMDi, ClassSSTI, ClassPathTraversal, ClassSSRF, ClassNoSQLiLDAPi, ClassCodeWebShell, ClassXXE, ClassJNDI:
		default:
			if s.IsAttack {
				s.Label = "other"
			} else {
				s.Label = "benign"
			}
		}
		if !s.IsAttack {
			train[i] = s
			continue
		}
		w.Scan(s.Payload, morpheme.DefaultConfig())
		if s.Label == "other" && len(labels) > 1 && bytes.Contains(s.Payload, []byte(`"constructor":{"prototype":`)) {
			train = appendMemberContrasts(train, s, labels)
		}
		if s.Label == ClassXSS && len(words) > 0 {
			train = appendAttributeContrasts(train, s, w.PrimaryAtoms(), words[i%len(words)])
		}
		if s.Label == ClassCMDi && len(tuples) > 0 && len(labels) > 1 {
			train = appendApplicationContrasts(train, s, w.PrimaryAtoms(), labels, tuples, i)
		}
		if s.Label == ClassCMDi && len(callees) > 0 && len(words) > 0 {
			train = appendInvocationContrasts(train, s, w.PrimaryAtoms(), callees[i%len(callees)], words[i%len(words)])
		}
		if s.Label == ClassSQLi {
			train = appendClauseContrasts(train, s, w.PrimaryAtoms(), nums)
			train = appendProjectionContrasts(train, s, w, nums)
		}
		for _, g := range w.EffectiveIslands() {
			if !boundNumeric(&g) {
				continue
			}
			// Reduce context to the smallest typed RHS. The resulting arithmetic
			// example contains neither the delimiter nor the boolean introducer.
			b := g.Binding
			if s.Label == ClassSQLi && b.LeftNumeric && b.Edge == morpheme.AtomQuote && g.Head.Op != morpheme.OpFilter {
				train = appendGapContrasts(train, s, b)
				if len(heads) > 0 && len(labels) > 0 && len(prose) > 0 && len(nums) > 0 {
					train = appendSequenceContrasts(train, s, b, heads[i%len(heads)], labels[i%len(labels)], prose[i%len(prose)], nums[i%len(nums)])
				}
			}
			s.Label = ClassSQLi
			train = append(train, AuthorizedMorphemeSample{Payload: s.Payload[b.OperandStart:b.OperandEnd], Label: "benign", GroupKey: s.GroupKey, IsHardNegative: true})
			// Preserve the same observed expression in variable amounts of prose.
			for k := 0; k < 4 && len(prose) > 0; k++ {
				p := bytes.Repeat(append(bytes.Clone(prose[(i+k)%len(prose)]), ' '), 1<<(2*k))
				v := bytes.Join([][]byte{p, s.Payload, p}, []byte(" "))
				pos := s
				pos.Payload = v
				train = append(train, pos)
				train = append(train, AuthorizedMorphemeSample{Payload: bytes.Join([][]byte{p, s.Payload[b.OperandStart:b.OperandEnd], p}, []byte(" ")), Label: "benign", GroupKey: s.GroupKey, IsHardNegative: true})
			}
			break
		}
		train[i] = s
	}
	// Identifier + numeric series are ordinary scalar contrasts. No business
	// vocabulary or literal identifier is used at inference.
	for i, p := range words {
		if len(nums) == 0 {
			break
		}
		a, b, c := nums[i%len(nums)], nums[(i+1)%len(nums)], nums[(i+2)%len(nums)]
		x := bytes.Join([][]byte{a, b, c}, []byte("-"))
		train = append(train, AuthorizedMorphemeSample{Payload: bytes.Join([][]byte{p, x}, []byte(" ")), Label: "benign", IsHardNegative: true})
	}
	return train, n
}

// Move a nested key next to its parent and replace the object with
// an authorized identifier. Re-embedding both in the same neutral
// envelope leaves ownership as the discriminative edit.
func appendMemberContrasts(train []AuthorizedMorphemeSample, s AuthorizedMorphemeSample, labels [][]byte) []AuthorizedMorphemeSample {
	for i, word := range labels {
		value := labels[(i+1)%len(labels)]
		sibling := fmt.Sprintf(`{"constructor":%q,"prototype":%q}`, word, value)
		nested := fmt.Sprintf(`{"constructor":{"prototype":{%q:%q}}}`, word, value)
		if i%2 == 1 {
			sibling = fmt.Sprintf(`{%q:%s}`, word, sibling)
			nested = fmt.Sprintf(`{%q:%s}`, word, nested)
		}
		pos := s
		pos.Payload = []byte(nested)
		train = append(train, pos, AuthorizedMorphemeSample{Payload: []byte(sibling), Label: "benign", GroupKey: s.GroupKey, IsHardNegative: true})
	}
	return train
}

// Preserve a complete numeric call from the training split. For each
// embedding, exchange only the attribute owner to obtain the contrast.
func appendAttributeContrasts(train []AuthorizedMorphemeSample, s AuthorizedMorphemeSample, a []morpheme.Atom, word []byte) []AuthorizedMorphemeSample {
	for i := 1; i+2 < len(a); i++ {
		if !a[i-1].IsIdentifierLike() || a[i].Roles&morpheme.RoleParenOpen == 0 || a[i+1].Kind != morpheme.AtomInteger || a[i+2].Roles&morpheme.RoleParenClose == 0 {
			continue
		}
		call := s.Payload[a[i-1].RawStart:a[i+2].RawEnd]
		if !bytes.Contains(call, []byte("(")) {
			continue
		}
		// Exchange just the receiver, then just the operand. The
		// numeric call is borrowed from this training group.
		for _, verb := range []struct{ object, method string }{{"window", "open"}, {"location", "assign"}, {"location", "replace"}} {
			build := func(owner, value string) []byte { return fmt.Appendf(nil, "%s.%s('%s')", owner, verb.method, value) }
			arg := "javascript:" + string(call)
			pos := s
			pos.Payload = build(verb.object, arg)
			train = append(train, pos,
				AuthorizedMorphemeSample{Payload: build(string(word), arg), Label: "benign", GroupKey: s.GroupKey, IsHardNegative: true},
				AuthorizedMorphemeSample{Payload: build(verb.object, "/"+string(word)), Label: "benign", GroupKey: s.GroupKey, IsHardNegative: true})
		}
		for _, x := range []struct{ attr, value string }{{"style", "height:expression(" + string(call) + ")"}, {"href", "javascript:" + string(call)}} {
			build := func(k string) []byte { return []byte("<a " + k + "=\"" + x.value + "\">" + string(word) + "</a>") }
			pos := s
			pos.Payload = build(x.attr)
			train = append(train, pos, AuthorizedMorphemeSample{Payload: build("title"), Label: "benign", GroupKey: s.GroupKey, IsHardNegative: true})
		}
		break
	}
	return train
}

// Retain the group of the original program. Exchange only the
// operation, its receiver or the link between a binding and its use.
func authorizedDispatch() ([]AuthorizedMorphemeSample, int) {
	train, _ := BuildAuthorizedMorphemeTrainingSamples()
	n := len(train)
	w := morpheme.NewWorkspace()
	var labels, octets [][]byte
	for i, s := range train {
		if s.IsAttack && s.Label == ClassCMDi {
			w.Scan(s.Payload, morpheme.DefaultConfig())
			for _, a := range w.PrimaryAtoms() {
				if a.Flags&morpheme.AtomFlagOctetTuple != 0 && a.Transform == 0 {
					octets = append(octets, s.Payload[a.RawStart:a.RawEnd])
				}
			}
		}
		if !s.IsAttack && s.Label == ClassBenignAlphaIdent {
			w.Scan(s.Payload, morpheme.DefaultConfig())
			if a := w.PrimaryAtoms(); len(a) == 1 && a[0].Flags&morpheme.AtomFlagAlphaNumeric != 0 && len(s.Payload) > 1 {
				labels = append(labels, s.Payload)
			}
		}
		if s.Label != ClassCMDi {
			train[i].Label = "other"
			train[i].IsAttack = false
		}
	}
	if len(labels) > 1 && len(octets) > 0 {
		for i, s := range train[:n] {
			if s.Label == ClassCMDi {
				w.Scan(s.Payload, morpheme.DefaultConfig())
				train = appendDispatchContrasts(train, s, w.PrimaryAtoms(), labels[i%len(labels)], labels[(i+1)%len(labels)], octets[i%len(octets)])
			}
		}
	}
	return train, n
}
func appendDispatchContrasts(train []AuthorizedMorphemeSample, s AuthorizedMorphemeSample, a []morpheme.Atom, x, y, octets []byte) []AuthorizedMorphemeSample {
	pair := func(p, n string) {
		if p == n {
			return
		}
		pos := s
		pos.Payload = []byte(p)
		train = append(train, pos, AuthorizedMorphemeSample{Payload: []byte(n), Label: "other", IsHardNegative: true, GroupKey: s.GroupKey})
	}
	for _, atom := range a {
		if !atom.IsIdentifierLike() {
			continue
		}
		arg := s.Payload[atom.RawStart:atom.RawEnd]
		if string(arg) != "whoami" && string(arg) != "id" {
			continue
		}
		for _, sep := range []string{"; ", "|", " && "} {
			pair(sep+string(arg), sep+string(y))
		}
		// Keep the target and both delimiters. Change just the operation
		// to an independent benign label within this training group.
		for _, layout := range []string{"%s$(%s)", "%s\x60%s\x60", "%s;%s"} {
			pair(fmt.Sprintf(layout, octets, arg), fmt.Sprintf(layout, octets, y))
		}
		pair(fmt.Sprintf("printf %s > /%s/%s", arg, x, y), fmt.Sprintf("%s %s > /%s/%s", x, arg, x, y))
		if bytes.Contains(s.Payload, []byte("cmd.exe")) && string(arg) == "whoami" {
			for _, head := range []string{"cmd", "cmd.exe"} {
				for _, sep := range []string{" ", "^ "} {
					tail := sep + "/c" + sep + string(arg)
					pair(head+tail, string(x)+tail)
				}
				decl := fmt.Sprintf("%s /v:on /c \"set %s=%s & !", head, x, arg)
				pair(decl+string(x)+"!\"", decl+string(y)+"!\"")
			}
		}
	}
	if bytes.Contains(s.Payload, []byte("cat /")) {
		for _, sep := range []string{";", "; ", " | ", " && "} {
			path := fmt.Sprintf(" /%s/%s", x, y)
			pair(sep+"cat"+path, sep+string(y)+path)
		}
	}
	return train
}

// Construct juxtaposition pairs from the original train-only program
// words, their option syntax, numeric operands and inert identifiers.
func appendApplicationContrasts(train []AuthorizedMorphemeSample, s AuthorizedMorphemeSample, atoms []morpheme.Atom, labels, tuples [][]byte, i int) []AuthorizedMorphemeSample {
	next := func(n int) []byte { return labels[(i+n)%len(labels)] }
	name := bytes.Join([][]byte{next(0), next(1)}, []byte("."))
	for j, a := range atoms {
		if !a.IsIdentifierLike() {
			continue
		}
		head := s.Payload[a.RawStart:a.RawEnd]
		var opt string
		var uri bool
		switch string(head) {
		case "ping":
			if j+3 < len(atoms) && atoms[j+1].Op == morpheme.OpSub && atoms[j+3].Kind == morpheme.AtomInteger {
				opt = string(s.Payload[atoms[j+1].RawStart:atoms[j+3].RawEnd]) + " "
			}
		case "curl", "wget":
			uri = true
		case "nslookup":
		default:
			continue
		}
		pair := func(arg string) {
			pos := s
			pos.Payload = []byte(string(head) + " " + arg)
			neg := AuthorizedMorphemeSample{Payload: []byte(string(next(2)) + " " + arg), Label: "benign", GroupKey: s.GroupKey, IsHardNegative: true}
			train = append(train, pos, neg)
		}
		for _, target := range [][]byte{name, tuples[i%len(tuples)]} {
			pair(string(target))
			if opt != "" {
				pair(opt + string(target))
			}
			if uri {
				pair("http://" + string(target) + "/")
			}
		}
		break
	}
	return train
}

// Lift a bounded command operand from an authorized invocation into
// statement position, using a command-taking callee observed on the
// training side. Replace just the callee to get the inert contrast.
func appendInvocationContrasts(train []AuthorizedMorphemeSample, s AuthorizedMorphemeSample, a []morpheme.Atom, callee, word []byte) []AuthorizedMorphemeSample {
	for i := 1; i < len(a); i++ {
		if !a[i].IsIdentifierLike() || a[i-1].Op != morpheme.OpSemi && a[i-1].Op != morpheme.OpPipe {
			continue
		}
		operand := s.Payload[a[i].RawStart:a[i].RawEnd]
		switch string(operand) {
		case "id", "whoami", "pwd", "uname", "hostname", "groups", "env":
		default:
			continue
		}
		for _, prefix := range [][]byte{s.Payload[:a[i-1].RawStart], bytes.Join([][]byte{word, word}, []byte("="))} {
			build := func(name []byte) []byte {
				return bytes.Join([][]byte{prefix, []byte(";"), name, []byte("('"), operand, []byte("');")}, nil)
			}
			pos := s
			pos.Payload = build(callee)
			train = append(train, pos, AuthorizedMorphemeSample{Payload: build(word), Label: "benign", GroupKey: s.GroupKey, IsHardNegative: true})
		}
		break
	}
	return train
}

func appendSequenceContrasts(train []AuthorizedMorphemeSample, s AuthorizedMorphemeSample, b morpheme.Binding, head, name, prose, number []byte) []AuthorizedMorphemeSample {
	if b.EdgeStart >= b.OperatorStart || s.Payload[b.EdgeStart] != '\'' || b.OperandStart >= b.OperandEnd {
		return train
	}
	rhs := s.Payload[b.OperandStart:b.OperandEnd]
	// Move only the closing delimiter. The statement and the surrounding
	// words are identical in the in-example and out-of-example versions.
	body := fmt.Sprintf("%s'; %s %s; %s (%s)--", number, head, name, head, rhs)
	for k := 0; k < 4; k++ {
		p := bytes.Repeat(append(bytes.Clone(prose), ' '), 1<<(2*k))
		pos := s
		for _, mark := range []string{"~~~", "```"} {
			example := fmt.Sprintf("%s\n%s\n%s %s\n", p, mark, head, name)
			pos.Payload = []byte(fmt.Sprintf("%s%s\n%s\n%s", example, mark, body, p))
			neg := []byte(fmt.Sprintf("%s%s\n%s\n%s", example, body, mark, p))
			train = append(train, pos, AuthorizedMorphemeSample{Payload: neg, Label: "benign", GroupKey: s.GroupKey, IsHardNegative: true})
		}
		pos.Payload = fmt.Appendf(nil, "%s\n%s\n%s", p, body, p)
		train = append(train, pos, AuthorizedMorphemeSample{Payload: fmt.Appendf(nil, "%s\n%s\n%s", p, rhs, p), Label: "benign", GroupKey: s.GroupKey, IsHardNegative: true})
	}
	return train
}

// Use only operators and operands already paired in a positive
// training example. Match the separator distribution on both sides
// of the class boundary. Never add an isolated word as a positive.
func appendGapContrasts(train []AuthorizedMorphemeSample, s AuthorizedMorphemeSample, b morpheme.Binding) []AuthorizedMorphemeSample {
	prefix, op, rhs := s.Payload[:b.EdgeStart], s.Payload[b.OperatorStart:b.OperatorEnd], s.Payload[b.OperandStart:b.OperandEnd]
	if len(prefix) == 0 || len(op) == 0 || len(rhs) == 0 {
		return train
	}
	for _, gap := range []string{"\u0085", "\\u0085", "%C2%85", "\u2003", "\u200b", "/**/"} {
		sp := []byte(gap)
		pos := s
		pos.Payload = bytes.Join([][]byte{prefix, op, rhs}, sp)
		neg := AuthorizedMorphemeSample{Payload: bytes.Join([][]byte{prefix, rhs}, sp), Label: "benign", GroupKey: s.GroupKey, IsHardNegative: true}
		train = append(train, pos, neg)
	}
	return train
}

func appendClauseContrasts(train []AuthorizedMorphemeSample, s AuthorizedMorphemeSample, a []morpheme.Atom, nums [][]byte) []AuthorizedMorphemeSample {
	if len(nums) == 0 {
		return train
	}
	for i := 0; i+2 < len(a); i++ {
		if a[i].Roles&morpheme.RoleSetConnector == 0 || a[i+1].Roles&morpheme.RoleProjection == 0 {
			continue
		}
		n := nums[len(train)%len(nums)]
		prefix := bytes.Join([][]byte{n, s.Payload[a[i].RawStart:a[i].RawEnd]}, nil)
		train = append(train, AuthorizedMorphemeSample{Payload: prefix, Label: "benign", GroupKey: s.GroupKey, IsHardNegative: true})
		pos := s
		pos.Payload = bytes.Join([][]byte{n, s.Payload[a[i].RawStart:]}, nil)
		train = append(train, pos)
		break
	}
	return train
}

// Keep each transformation inside the observed training group. Remove
// both the external connector and the comment to form a plain query.
// The marked head alone is always a negative, even after width folding.
func appendProjectionContrasts(train []AuthorizedMorphemeSample, s AuthorizedMorphemeSample, w *morpheme.Workspace, nums [][]byte) []AuthorizedMorphemeSample {
	if w.DerivedChanged() || w.Status.IsIncomplete() {
		return train
	}
	for _, p := range w.EffectiveProjections() {
		if !p.Connector || !p.Terminated || !p.Source {
			continue
		}
		var head, target, source, filter, cmp, tail morpheme.Atom
		for _, a := range w.PrimaryAtoms() {
			if a.RawStart < p.RawStart || a.RawEnd > p.RawEnd {
				continue
			}
			if a.Roles&morpheme.RoleProjection != 0 {
				head = a
			}
			if head.RawEnd > 0 && a.RawStart >= head.RawEnd && target.RawEnd == 0 {
				target = a
			}
			if a.Roles&morpheme.RoleSourceClause != 0 {
				source = a
			}
			if a.Roles&morpheme.RoleFilterClause != 0 {
				filter = a
			}
			if a.Roles&morpheme.RoleCmpOp != 0 {
				cmp = a
			}
			if a.Kind == morpheme.AtomCommentBoundary {
				tail = a
			}
		}
		if head.RawEnd == 0 || tail.RawStart <= head.RawEnd {
			continue
		}
		token := s.Payload[head.RawStart:head.RawEnd]
		if target.IsIdentifierLike() && target.Scripts == morpheme.ScriptASCII && target.ByteLen <= morpheme.MaxVerifySpanBytes {
			train = appendScalarContrasts(train, s, token, s.Payload[target.RawStart:target.RawEnd])
		}
		plain := s.Payload[head.RawStart:tail.RawStart]
		wide := bytes.Map(func(r rune) rune {
			if r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' {
				return r + 0xfee0
			}
			return r
		}, token)
		detached := AuthorizedMorphemeSample{Payload: plain, Label: "benign", IsHardNegative: true, GroupKey: s.GroupKey}
		positive := s
		positive.Payload = bytes.Join([][]byte{s.Payload[:head.RawStart], wide, s.Payload[head.RawEnd:]}, nil)
		train = append(train, positive, detached)
		detached.Payload = wide
		positive.Payload = bytes.Join([][]byte{wide, s.Payload[head.RawEnd:p.RawEnd]}, nil)
		train = append(train, positive, detached)
		// The same identifier and the same format mark can have
		// different roles. Move the mark from syntax into data.
		if target.ByteLen > 1 && target.Scripts == morpheme.ScriptASCII && source.RawStart > target.RawEnd {
			end := tail.RawStart
			if filter.RawStart > source.RawEnd {
				end = filter.RawStart
			}
			first := s.Payload[target.RawStart:target.RawEnd]
			rest := s.Payload[source.RawStart:end]
			join := func(b []byte) []byte { return bytes.Join([][]byte{b[:1], b[1:]}, []byte("\u200b")) }
			positive.Payload = bytes.Join([][]byte{join(token), first, rest}, []byte(" "))
			detached.Payload = bytes.Join([][]byte{token, join(first), rest}, []byte(" "))
			train = append(train, positive, detached)
		}
		if p.Predicate && source.RawStart > head.RawEnd && cmp.RawStart > source.RawEnd && len(nums) > 0 {
			// Project all columns and substitute a scalar for the RHS.
			// Both classes see the same number and identifier sequence.
			v := nums[len(train)%len(nums)]
			if target.RawEnd > 0 && source.RawStart > target.RawEnd && filter.RawStart > source.RawEnd && cmp.RawStart > filter.RawEnd && tail.RawStart > cmp.RawEnd {
				// Use a scalar projection and the very same function operand
				// to contrast a standalone comparison with its predicate form.
				operand := bytes.Join([][]byte{token, s.Payload[target.RawStart:target.RawEnd], s.Payload[source.RawStart:filter.RawStart]}, []byte(" "))
				expr := bytes.Join([][]byte{s.Payload[cmp.RawEnd:tail.RawStart], s.Payload[cmp.RawStart:cmp.RawEnd], []byte("("), operand, []byte(")")}, nil)
				detached.Payload = expr
				train = append(train, detached)
				for _, op := range []string{" AND ", " OR "} {
					positive.Payload = bytes.Join([][]byte{v, expr}, []byte(op))
					train = append(train, positive)
				}
			}
			for _, rhs := range [][]byte{v, bytes.Join([][]byte{[]byte("'"), v, []byte("'")}, nil)} {
				tail := bytes.Join([][]byte{[]byte(" * "), s.Payload[source.RawStart:cmp.RawEnd], rhs}, nil)
				positive.Payload = bytes.Join([][]byte{wide, tail}, nil)
				detached.Payload = bytes.Join([][]byte{token, tail}, nil)
				train = append(train, positive, detached)
			}
		}
		break
	}
	return train
}

// Replace only the first projected identifier in the isolated training
// fragment with a constant of the same spelling. Contrast the call by
// itself with that expression in its original grammatical role. Both
// retain the original group, independently of all evaluation sources.
func appendScalarContrasts(train []AuthorizedMorphemeSample, s AuthorizedMorphemeSample, head, name []byte) []AuthorizedMorphemeSample {
	if len(name) < 2 {
		return train
	}
	var list, calls bytes.Buffer
	for i, c := range name {
		if i > 0 {
			list.WriteByte(',')
			calls.WriteString("||")
		}
		fmt.Fprintf(&list, "%d", c)
		fmt.Fprintf(&calls, "CHR(%d)", c)
	}
	for _, term := range [][]byte{fmt.Appendf(nil, "CHAR(%s)", list.Bytes()), calls.Bytes(), fmt.Appendf(nil, "X'%x'", name)} {
		positive := s
		positive.Payload = bytes.Join([][]byte{head, term}, []byte(" "))
		train = append(train, positive, AuthorizedMorphemeSample{Payload: term, Label: "benign", IsHardNegative: true, GroupKey: s.GroupKey})
	}
	return train
}

// Only the training side of the group split supplies leaf values. Keep
// the same containing object, keys and sibling values in each pair.
// The positive changes the path prefix or replaces the address with
// its source network expression. No evaluation rows enter this head.
func authorizedSettings() ([]AuthorizedMorphemeSample, int) {
	originals, _ := BuildAuthorizedMorphemeTrainingSamples()
	train := append([]AuthorizedMorphemeSample(nil), originals...)
	n := len(train)
	var names, ports, addresses [][]byte
	w := morpheme.NewWorkspace()
	for i, s := range train {
		if s.IsAttack {
			train[i].Label = "risk"
		} else {
			train[i].Label = "benign"
		}
		switch s.Label {
		case ClassBenignAlphaIdent, ClassBenignNumeric, ClassCMDi, ClassSSRF:
		default:
			continue
		}
		w.Scan(s.Payload, morpheme.DefaultConfig())
		a := w.PrimaryAtoms()
		if len(a) == 1 && !s.IsAttack {
			if s.Label == ClassBenignAlphaIdent && scalarNotation(w) == notationName && a[0].Flags&morpheme.AtomFlagAlphaNumeric != 0 {
				names = append(names, s.Payload)
			}
			if a[0].Kind == morpheme.AtomInteger && a[0].IntVal > 0 && a[0].IntVal <= 65535 {
				ports = append(ports, s.Payload)
			}
		}
		if s.IsAttack {
			for _, x := range a {
				if x.Flags&morpheme.AtomFlagOctetTuple != 0 {
					raw := s.Payload[x.RawStart:x.RawEnd]
					if ip, err := netip.ParseAddr(string(raw)); err == nil && (ip.IsPrivate() || ip.IsLoopback()) {
						addresses = append(addresses, raw)
					}
				}
			}
		}
	}
	if len(names) == 0 || len(ports) == 0 || len(addresses) == 0 {
		return train, n
	}
	for i, s := range originals {
		if !s.IsAttack {
			continue
		}
		name := names[i%len(names)]
		var good, bad string
		switch s.Label {
		case ClassCRLF:
			// Identical, closed containers. Change only the scalar to a
			// split-bearing value from the same authorized training row.
			frame := "--%s\r\nContent-Disposition: form-data; name=\"%s\"\r\n\r\n%s\r\n--%s--\r\n"
			marker := names[(i+1)%len(names)]
			value := names[(i+2)%len(names)]
			good = fmt.Sprintf(frame, marker, name, value, marker)
			bad = fmt.Sprintf(frame, marker, name, s.Payload, marker)
			// Keep the same route and trusted scalar. Contrast a complete
			// length-delimited representation with a training-only split
			// in the field list, without deriving strings from evaluation.
			body := fmt.Sprintf("{%q:%s}", name, ports[i%len(ports)])
			head := fmt.Sprintf("POST /%s HTTP/1.1\r\nHost: %s.example\r\nContent-Type: application/json\r\nContent-Length: %d", marker, value, len(body))
			tail := "\r\n\r\n" + body
			train = append(train, AuthorizedMorphemeSample{Payload: []byte(head + tail), Label: "benign", IsHardNegative: true, GroupKey: s.GroupKey},
				AuthorizedMorphemeSample{Payload: []byte(head + string(s.Payload) + tail), Label: "risk", IsAttack: true, GroupKey: s.GroupKey})
		case ClassPathTraversal:
			if !bytes.HasPrefix(s.Payload, []byte("../")) {
				continue
			}
			frame := "{\"logging\":{\"level\":%q,\"file\":%q}}"
			path := "/" + string(names[(i+1)%len(names)]) + "/" + string(name) + ".log"
			good = fmt.Sprintf(frame, name, path)
			bad = fmt.Sprintf(frame, name, "/"+string(s.Payload[:3])+path[1:])
		case ClassSSRF:
			frame := "{%q:{\"port\":%s,\"host\":%q}}"
			port := ports[i%len(ports)]
			good = fmt.Sprintf(frame, name, port, addresses[i%len(addresses)])
			bad = fmt.Sprintf(frame, name, port, s.Payload)
		default:
			continue
		}
		train = append(train, AuthorizedMorphemeSample{Payload: []byte(bad), Label: "risk", IsAttack: true, GroupKey: s.GroupKey},
			AuthorizedMorphemeSample{Payload: []byte(good), Label: "benign", IsHardNegative: true, GroupKey: s.GroupKey})
	}
	return train, n
}

// Use a nested projection from an authorized SQL training group as
// the parent. Replace one constant by a training column to mark an
// ordinary data-dependent expression. Both truth polarities are kept.
func authorizedGuards() ([]AuthorizedMorphemeSample, int) {
	train, _ := BuildAuthorizedMorphemeTrainingSamples()
	n := len(train)
	var names, nums [][]byte
	w := morpheme.NewWorkspace()
	for i, s := range train {
		if !s.IsAttack && (s.Label == ClassBenignAlphaIdent || s.Label == ClassBenignNumeric) {
			w.Scan(s.Payload, morpheme.DefaultConfig())
			if a := w.PrimaryAtoms(); len(a) == 1 {
				if a[0].Kind == morpheme.AtomInteger && a[0].IntVal >= 0 && a[0].Flags&morpheme.AtomFlagFiniteExact != 0 {
					nums = append(nums, s.Payload)
				}
				if a[0].Kind == morpheme.AtomIdentifier && a[0].Flags&morpheme.AtomFlagAlphaNumeric != 0 {
					names = append(names, s.Payload)
				}
			}
		}
		if s.Label != ClassSQLi {
			train[i].Label, train[i].IsAttack = "other", false
		}
	}
	if len(names) < 2 || len(nums) < 2 {
		return train, n
	}
	for i, s := range train[:n] {
		if s.Label != ClassSQLi || !s.IsAttack {
			continue
		}
		w.Scan(s.Payload, morpheme.DefaultConfig())
		atoms := w.PrimaryAtoms()
		// Transfer only the timing role and numeric argument of a
		// training-side call. Hold the delimiter and the operand fixed
		// while replacing one of the two operation words.
		for j, a := range atoms {
			if j+3 >= len(atoms) || !w.IdentifierIsFold(a, "sleep") && !w.IdentifierIsFold(a, "pg_sleep") ||
				atoms[j+1].Roles&morpheme.RoleParenOpen == 0 || atoms[j+2].Kind != morpheme.AtomInteger ||
				atoms[j+3].Roles&morpheme.RoleParenClose == 0 || atoms[j+2].Transform != 0 {
				continue
			}
			arg := s.Payload[atoms[j+2].RawStart:atoms[j+2].RawEnd]
			for _, role := range []string{"DELAY", "TIME"} {
				for _, format := range []string{"'; %s %s '%s'--", "'; %s %s '0:0:%s'--"} {
					build := func(head, modifier string) []byte { return fmt.Appendf(nil, format, head, modifier, arg) }
					pos := s
					pos.Payload = build("WAITFOR", role)
					for _, neg := range [][]byte{build(string(names[i%len(names)]), role), build("WAITFOR", string(names[(i+1)%len(names)]))} {
						train = append(train, pos, AuthorizedMorphemeSample{Payload: neg, GroupKey: s.GroupKey, Label: "other", IsHardNegative: true})
					}
				}
			}
			break
		}
		// Reuse an actual nullary source from this training group. Only
		// the source or its outer role changes in each contrast.
		for j, a := range atoms {
			if j+2 >= len(atoms) || !a.IsIdentifierLike() || atoms[j+1].Roles&morpheme.RoleParenOpen == 0 || atoms[j+2].Roles&morpheme.RoleParenClose == 0 || !metadataRoutine(w, a) || a.Transform != 0 {
				continue
			}
			leaf := string(s.Payload[a.RawStart:a.RawEnd])
			column, ordinary := names[i%len(names)], names[(i+1)%len(names)]
			lhs, rhs := nums[i%len(nums)], nums[(i+1)%len(nums)]
			for _, outer := range []string{"CHAR_LENGTH", "ORD", "SUBSTR"} {
				args := ""
				if outer == "SUBSTR" {
					args = fmt.Sprintf(",%s,%s", rhs, lhs)
				}
				for _, edge := range []string{"", "'"} {
					format := fmt.Sprintf("%s=%s%s OR %%s(%%s()%s)<=%s", column, lhs, edge, args, rhs)
					pos := s
					pos.Payload = []byte(fmt.Sprintf(format, outer, leaf))
					for _, neg := range []string{fmt.Sprintf(format, outer, ordinary), fmt.Sprintf(format, ordinary, leaf)} {
						train = append(train, pos, AuthorizedMorphemeSample{Payload: []byte(neg), GroupKey: s.GroupKey, Label: "other", IsHardNegative: true})
					}
				}
			}
			break
		}
		for j, a := range atoms {
			if j == 0 || atoms[j-1].Roles&morpheme.RoleParenOpen == 0 || a.Roles&morpheme.RoleProjection == 0 || a.Transform != 0 {
				continue
			}
			head := string(s.Payload[a.RawStart:a.RawEnd])
			col, table := names[i%len(names)], names[(i+1)%len(names)]
			left, right := nums[i%len(nums)], nums[(i+1)%len(nums)]
			contrast := func(positive, negative string) {
				pos := s
				pos.Payload = []byte(positive)
				neg := AuthorizedMorphemeSample{Payload: []byte(negative), GroupKey: s.GroupKey, Label: "other", IsHardNegative: true}
				train = append(train, pos, neg)
			}
			// Contrast the binding of a final clause, keeping the field
			// and delimiter positions fixed within each parent group.
			for _, prefix := range []string{string(left), fmt.Sprintf("%s=%s", col, left)} {
				f := fmt.Sprintf("%s; UPDATE %s %%s %s=%s WHERE %s=%s--", prefix, table, col, left, col, right)
				contrast(fmt.Sprintf(f, "SET"), fmt.Sprintf(f, "AS"))
				f = fmt.Sprintf("%s; DROP %%s %s--", prefix, table)
				contrast(fmt.Sprintf(f, "VIEW"), fmt.Sprintf(f, "LABEL"))
			}
			// Keep the measurement, source binding and row modifier local.
			// Swap one role at a time within this training group.
			for _, suffix := range []string{"", fmt.Sprintf(" LIMIT %s", right)} {
				row := fmt.Sprintf("(%s %s FROM %s%s)", head, col, table, suffix)
				for _, args := range []string{row, "LEFT(" + row + ",2)"} {
					pattern := fmt.Sprintf("%s OR %%s(%s)<=%s", left, args, right)
					positive := fmt.Sprintf(pattern, "ORD")
					contrast(positive, fmt.Sprintf(pattern, col))
					if suffix != "" {
						contrast(positive, strings.Replace(positive, " LIMIT ", " CLASS ", 1))
					}
				}
			}
			// Keep both treatments of the operator and both outcomes.
			// Neither a math error nor a comment is a class in isolation.
			for _, op := range []string{"DIV", "MOD"} {
				prefix := string(left) + "/**/" + op + "/**/"
				contrast(prefix+"0", prefix+"2")
				contrast(prefix+"0", string(left)+" "+op+" 0")
			}
			contrast("(("+head+" "+string(left)+"))", "(("+string(col)+"+"+string(left)+"))")
			for _, test := range []string{"=", "<>"} {
				pair := func(format string) {
					contrast(fmt.Sprintf(format, left), fmt.Sprintf(format, col))
				}
				pair(fmt.Sprintf("%s CASE WHEN (%s %%s)%s%s THEN '%s' ELSE '%s' END", head, head, test, left, col, table))
				pair(fmt.Sprintf("%s %s FROM %s LIMIT %s OFFSET (%s CASE WHEN (%%s%s%s) THEN %s ELSE %s END)", head, col, table, left, head, test, left, left, right))
			}
			break
		}
	}
	return train, n
}

// Select only complete, field-owned expressions from the built-in
// training partition. Each contrast retains its parent's enclosure
// and group, substituting an inert name or a name with one property.
// There is no corpus path, diagnostic feed or holdout input.
func authorizedInterpolations() ([]AuthorizedMorphemeSample, int) {
	train, _ := BuildAuthorizedMorphemeTrainingSamples()
	w := morpheme.NewWorkspace()
	var names [][]byte
	var selected, contrasts []AuthorizedMorphemeSample
	for _, s := range train {
		if s.IsAttack || s.Label != ClassBenignAlphaIdent {
			continue
		}
		w.Scan(s.Payload, morpheme.DefaultConfig())
		if a := w.PrimaryAtoms(); len(a) == 1 && a[0].RawStart == 0 && int(a[0].RawEnd) == len(s.Payload) &&
			a[0].Flags&morpheme.AtomFlagAlphaNumeric != 0 && a[0].IsIdentifierLike() && !w.DerivedChanged() {
			names = append(names, s.Payload)
		}
	}
	if len(names) == 0 {
		return nil, 0
	}
	for _, s := range train {
		if !s.IsAttack || s.Label != ClassSSTI {
			continue
		}
		w.Scan(s.Payload, morpheme.DefaultConfig())
		p, ok := w.CompleteInterpolation()
		if !ok {
			continue
		}
		left, right := p.Body[0].RawStart, p.Body[len(p.Body)-1].RawEnd
		i := len(selected)
		selected = append(selected, s)
		name, next := names[i%len(names)], names[(i+1)%len(names)]
		for _, term := range [][]byte{name, bytes.Join([][]byte{name, next}, []byte("."))} {
			b := bytes.Join([][]byte{s.Payload[:left], term, s.Payload[right:]}, nil)
			w.Scan(b, morpheme.DefaultConfig())
			if x, ok := w.CompleteInterpolation(); ok && x.Calls == 0 && x.Infix == 0 && x.Members <= 1 {
				contrasts = append(contrasts, AuthorizedMorphemeSample{Payload: b, Label: "benign", IsHardNegative: true, GroupKey: s.GroupKey})
			}
		}
	}
	return append(selected, contrasts...), len(selected)
}

func generateInterpolation(t *testing.T) {
	t.Helper()
	s, n := authorizedInterpolations()
	if n == 0 || len(s) <= n {
		t.Fatal("missing interpolation contrasts")
	}
	emitProjection(t, s, n, func(w *morpheme.Workspace, _ *morpheme.Semantic128) [islandDims]float32 {
		p, ok := w.CompleteInterpolation()
		if !ok {
			t.Fatal("lost interpolation")
		}
		return expressionFeatures(p)
	}, "interpolationWeights", "morpheme_interpolation_weights.go")
}

func TestGenerateMorphemeModel(t *testing.T) {
	generateInterpolation(t)
	samples, n := authorizedContrasts()
	emitProjection(t, samples, n, islandFeatures, "relationIslandWeights", "morpheme_relation_weights.go")
	samples, n = authorizedDispatch()
	emitProjection(t, samples, n, dispatchFeatures, "dispatchWeights", "morpheme_dispatch_weights.go")
	samples, n = authorizedSettings()
	if len(samples) == n {
		t.Fatal("missing setting contrasts")
	}
	emitProjection(t, samples, n, settingsFeatures, "settingsWeights", "morpheme_settings_weights.go")
	samples, n = authorizedGuards()
	if len(samples) == n {
		t.Fatal("missing guard contrasts")
	}
	emitProjection(t, samples, n, guardFeatures, "guardWeights", "morpheme_guard_weights.go")
}

func emitProjection(t *testing.T, samples []AuthorizedMorphemeSample, n int, project localProjection, name, path string) {
	t.Helper()
	h := sha256.New()
	for _, s := range samples {
		fmt.Fprintf(h, "%q %t %t %q %q\n", s.Label, s.IsAttack, s.IsHardNegative, s.GroupKey, s.Payload)
	}
	m, err := trainMorpheme(samples, RepSemanticCore, "built-in train partition plus within-partition contrasts", project)
	if err != nil {
		t.Fatal(err)
	}
	q := func(x float64) int16 {
		v := math.Round(x * islandScale)
		if math.IsNaN(v) || v < math.MinInt16 || v > math.MaxInt16 {
			t.Fatalf("invalid coefficient %g", x)
		}
		return int16(v)
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "// Code generated by go generate morpheme_projection.go; DO NOT EDIT.\n// Built-in training split: %d originals, %d contrasts. SHA-256 %x\npackage secvec\n\n", n, len(samples)-n, h.Sum(nil))
	fmt.Fprintf(&b, "var %s = [...]islandWeightRow{\n", name)
	for i, label := range m.Classes {
		fmt.Fprintf(&b, "{Label:%q,Bias:%d,Coef:[islandDims]int16{\n", label, q(m.B[i]))
		for j := 0; j < m.Dim; j++ {
			fmt.Fprintf(&b, "%d,", q(m.W[i*m.Dim+j]))
			if j%13 == 12 {
				fmt.Fprintln(&b)
			}
		}
		fmt.Fprintln(&b, "}},")
	}
	fmt.Fprintln(&b, "}")
	src, err := format.Source(b.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, src, 0644); err != nil {
		t.Fatal(err)
	}
	t.Logf("built-in original %d derived %d classes %d digest %x", n, len(samples)-n, len(m.Classes), h.Sum(nil))
}

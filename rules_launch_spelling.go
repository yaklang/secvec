package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// Only the word roles are specific to this detector. Quoting, mark
// ownership, alternatives and emitted offsets belong to the grammar.
var markedNativeWords = func() *ragel.MarkedWordsPlan {
	s := ragel.MarkedWordsSpec{
		Space: " \t", Break: ";", Pair: "&|", Quote: "'\"",
		Mark: '^', Alternate: 0x60, NoEscape: '\'', MarkedSpace: ' ', HeadLead: '/',
		Words: fieldplan.CompileWireForms("(?:(?:/usr)?/bin/)?(?i:cmd(?:\\.exe)?)", "(?i:/c|/k)"),
		Head:  1, Selector: 2,
	}
	for i := range s.Allowed {
		s.Allowed[i] = i >= ' ' && i < 127 || i == '\t'
		s.Escapable[i] = isASCIIAlphaByte(byte(i))
	}
	p, err := ragel.CompileMarkedWords(s)
	if err != nil {
		panic(err)
	}
	return p
}()

func escapedNativeProgram(b []byte) bool {
	if len(b) < 4 || len(b) > 512 {
		return false
	}
	var rx ragel.MarkedReader
	if rx.Reset(markedNativeWords) != nil {
		return false
	}
	v, err := rx.Feed(b, true)
	if err != nil {
		return false
	}
	if v.WrappedSize > 0 {
		p := v.Wrapped[:v.WrappedSize]
		if nativeStatus(p) || completeLaunchBytes(p) {
			return true
		}
	}
	if i := v.FirstMark; i >= 2 && i+3 < len(b) && b[i+1] == '|' && nativeStatus(trimScalar(b[:i])) {
		if right := trimScalar(b[i+2:]); eqFoldASCII(right, "more") || eqFoldASCII(right, "more.com") ||
			eqFoldASCII(right, "sort") || eqFoldASCII(right, "clip") {
			return true
		}
	}
	if v.Status != 0 || v.Count == 0 || v.Rows[v.Count-1].Mark == 0 {
		return false
	}
	changed := false
	for i := range v.Rows[:v.Count] {
		row := &v.Rows[i]
		marks := int(row.Words[0].Marks)
		if row.Nested && row.Count > 2 {
			marks += int(row.Words[2].Marks)
		}
		if !markedInvocation(row, v.Text[:v.Size], marks) {
			return false
		}
		changed = changed || marks > 0
	}
	return changed
}

func markedInvocation(s *ragel.MarkedRow, buf []byte, marks int) bool {
	escape := s.Mark
	var w [12][]byte
	for i, span := range s.Words[:s.Count] {
		w[i] = buf[span.Start:span.End]
	}
	prog, args := w[0], w[1:s.Count]
	if s.Nested && len(args) >= 2 {
		prog, args = args[1], args[2:]
	}

	if name := fieldplan.NativeProgram(prog); name != "" {
		if name == "script" && escape == '^' && marks >= 2 && len(args) == 2 && fieldplan.TokenUnit(args[1]).HasAny(fieldplan.UnitNativeName) {
			// A relative script name needs an explicit matching engine.
			return eqFoldASCII(args[0], "//e:jscript") && fileType(args[1], ".js", ".jse") ||
				eqFoldASCII(args[0], "//e:vbscript") && fileType(args[1], ".vbs", ".vbe")
		}
		a := launchArgs{name: name, wrapped: true}
		for _, span := range s.Words[s.Count-len(args) : s.Count] {
			a.slots[a.n].lo, a.slots[a.n].hi = span.Start, span.End
			a.n++
		}
		if a.match(buf) {
			return true
		}
	}
	if marks == 0 {
		return false
	}
	if eqFoldASCII(prog, "curl") || eqFoldASCII(prog, "wget") || eqFoldASCII(prog, "Invoke-WebRequest") {
		return len(args) == 1 && remoteFile(args[0])
	}
	if eqFoldASCII(prog, "New-Object") {
		return escape == 0x60 && marks >= 2 && len(args) == 1 && webClientType(args[0])
	}
	return powerShellWord(prog, args, marks)
}

func powerShellWord(word []byte, args [][]byte, marks int) bool {
	verb, noun, compound := takeOperand(word, '-')
	if !compound {
		return marks >= 2 && eqFoldASCII(word, "iex") && len(args) == 0
	}
	get := eqFoldASCII(verb, "Get")
	if len(args) == 0 {
		return marks >= 2 && (get && (eqFoldASCII(noun, "Process") || eqFoldASCII(noun, "Service") ||
			eqFoldASCII(noun, "ComputerInfo") || eqFoldASCII(noun, "Location") || eqFoldASCII(noun, "ChildItem")) ||
			eqFoldASCII(verb, "Invoke") && eqFoldASCII(noun, "Expression"))
	}
	if eqFoldASCII(verb, "Start") && eqFoldASCII(noun, "Process") {
		return len(args) == 1 && (fieldplan.TokenUnit(args[0]).HasAny(fieldplan.UnitNativeName | fieldplan.UnitNativePath))
	}
	if eqFoldASCII(args[0], "-Path") || eqFoldASCII(args[0], "-LiteralPath") {
		args = args[1:]
	}
	if len(args) == 0 || !fieldplan.TokenUnit(args[0]).HasAny(fieldplan.UnitNativePath|fieldplan.UnitFile|fieldplan.UnitNativeName) &&
		!(operandStarts(args[0], "./") && fieldplan.TokenUnit(args[0][2:]).HasAny(fieldplan.UnitNativeName)) {
		return false
	}
	switch {
	case get && (eqFoldASCII(noun, "Content") || eqFoldASCII(noun, "ChildItem")):
		return len(args) == 1
	case eqFoldASCII(verb, "Remove") && eqFoldASCII(noun, "Item"):
		return len(args) == 1 || len(args) == 2 && eqFoldASCII(args[1], "-Force")
	case (eqFoldASCII(verb, "Set") || eqFoldASCII(verb, "Add")) && eqFoldASCII(noun, "Content"):
		return len(args) == 3 && eqFoldASCII(args[1], "-Value") && fieldplan.TokenUnit(args[2]).HasAny(fieldplan.UnitNativeName)
	}
	return false
}

package vecplan

import (
	"github.com/yaklang/minirehs"
	"github.com/yaklang/minirehs/ragel"
)

// DocumentSlots counts both the marker and the complete containing form.
// Absence of the latter is never evidence of a quoted example.
type DocumentSlots struct {
	Lookup, Case, Read, Heading, Invocation, QueryCaption, ReadCaption, ReadRow ragel.SlotID
	Opening, Format, Sample, Label, Body, Special, QuotedSpecial                ragel.SlotID
}

func DeclareDocumentSlots(b *ragel.Builder) (s DocumentSlots) {
	add := func(name string, e ragel.Expr) ragel.SlotID {
		slot := b.Slot("citation_" + name)
		b.RuleCount(slot, 1, b.GuardTrack(ragel.TrackMaskRaw, b.GuardNotInFence(e)))
		return slot
	}
	row := func(name, pattern string) ragel.SlotID {
		return add(name, b.Re(`(?m)^`+pattern+`\r?$`, minirehs.FlagCaseless))
	}
	s.Lookup = add("lookup", b.Lit("$(which "))
	s.Case = add("case", b.LitI("case when "))
	s.Read = add("read", b.LitI("select "))
	const label = `\*\*[a-z :\x{3400}-\x{9fff}：]*[a-z\x{3400}-\x{9fff}][a-z :\x{3400}-\x{9fff}：]*\*\*\x60`
	const ident = `[a-z_][a-z0-9_]*`
	const stmt = `select ` + ident + ` from ` + ident + ` where ` + ident + `=[0-9]{1,9}`
	s.Heading = row("heading", `\*\*case when [a-z :\x{3400}-\x{9fff}：]*[a-z\x{3400}-\x{9fff}][a-z :\x{3400}-\x{9fff}：]*\*\*`)
	s.ReadRow = row("read_row", stmt)
	s.ReadCaption = row("read_caption", label+stmt+`( order by `+ident+`)?\x60`)
	s.QueryCaption = row("query_caption", label+`[a-z_0-9., (]*case when \(`+stmt+`\) then [a-z_0-9]+( else [a-z_0-9]+)? end\)*\x60`)
	s.Invocation = add("invocation", b.Re(`\x60[a-zA-Z0-9_./-]+ -[a-zA-Z]+ \$\(which [a-zA-Z0-9_.-]+\) [a-zA-Z0-9_./-]+\x60`, 0))
	s.Opening = add("opening", b.Lit("{{"))
	s.Format = add("format", b.Re(`"(\\\\[a-zA-Z]+|[_^])\{\{\{[0-9]\}\}\}"`, 0))
	s.Sample = row("sample", ident+`\("[a-z0-9_-]+",`)
	s.Label = row("label", `[ \t]*"\[keyword [a-z0-9_-]+\] [a-z0-9_. -]+( \x60)?",`)
	s.Body = row("body", `[ \t]*"([ &a-z0-9_-]+ )?\[string [a-z0-9_-]+\]"\);`)
	s.Special = add("special", b.AnyLitI(" -command ", " && "))
	s.QuotedSpecial = add("quoted_special", b.AnyLitI(" -command \x60\",", " && "))
	return
}

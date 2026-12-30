//go:build minirehs_regions

package vecplan

import "github.com/yaklang/minirehs/ragel"

// These IDs describe structural evidence. The sibling plans package
// supplies the wire spellings which may produce it.
const (
	SequenceLead = iota
	ResponseLead
	NumberedResponseLead
	NestedMessageLead
)
const (
	CountLabel = iota
	TransferLabel
	AddressLabel
	FormatLabel
)
const (
	MarkupValue = iota
)
const (
	SequenceVersion = iota
	ScalarSignalsSeen
	ScriptEffectsSeen
	ProjectPathsSeen
)

// DocumentGroups are permissions to observe terms, independent of the
// consumer's policy. Each group ORs the full dictionary, including bits
// in the second bank, into one passive signal.
func DocumentGroups() []ragel.LineTermGroup {
	return []ragel.LineTermGroup{
		{Bit: ScalarSignalsSeen, Terms: ScalarSignals().Base},
		{Bit: ScriptEffectsSeen, Terms: expressionEffectsTerms},
		{Bit: ProjectPathsSeen, Terms: projectPathsTerms},
	}
}

var expressionEffectsTerms = elementTerms(
	"constructor", "prototype", "process", "require", "import", "eval", "function(",
	"new function", "child_process", "exec", "spawn", "fetch", "xmlhttprequest", "document",
	"window", "globalthis", "alert", "prompt", "confirm", "assign", "setprototypeof", "reflect",
	"http:", "https:", "javascript:",
)

var projectPathsTerms = elementTerms(
	"/etc", "/proc", "/var", "/usr", "/root", "/home", "/tmp", "passwd", "shadow", "win.ini",
	"boot.ini", "web.config", ".env", "id_rsa", "authorized_keys", "hosts",
)

package cookieplan

import (
	"regexp"
	"strings"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// Preserve all existing fragment IDs, including the detail and suffix
// outputs, when extending the primary classifier with a terminal prefix.
const (
	LinkedHead ragel.FactID = cookieDetachedBody + iota + 1
	LinkUnknown
	LinkEqual
	LinkDifferent
	LinkedPrefix = 1 << (LinkedHead - Simple)
)

// Classify only dictionary constants at construction. The same classes
// bind the program names in the standalone grammar.
var linkedWords = func() struct{ head, Receiver string } {
	var heads, receivers []string
	for _, name := range strings.Split(FragmentPOSIX, "|") {
		switch fieldplan.ProgramClass([]byte(name)) {
		case "transfer":
			heads = append(heads, regexp.QuoteMeta(name))
		case "shell", "php", "ruby", "node", "lua":
			receivers = append(receivers, regexp.QuoteMeta(name))
		}
	}
	receivers = append(receivers, `(?:pypy|python|perl)`+fieldplan.ProgramVersion)
	return struct{ head, Receiver string }{fragmentBin + "(?:" + strings.Join(heads, "|") + ")", fragmentBin + "(?:" + strings.Join(receivers, "|") + ")"}
}()

func compileCookiePrimary(forms ...string) *ragel.ASCIIClassifier {
	n := len(forms)
	mask := make([]uint64, n+1)
	for i := 0; i < n; i++ {
		mask[i] = 1 << i
	}
	mask[n] = LinkedPrefix
	p, err := fieldplan.CompileWireForms(append(forms, linkedWords.head+`[ \t]`)...).WithOutputs(mask...)
	if err != nil {
		panic(err)
	}
	return p
}

// This is a closed subset of the existing launchSave / launchFile
// production. There is no option before the address and no substitution
// inside it. Its first host byte is alphanumeric. The address cannot
// terminate at EOF. Only an output option may follow. The receiver is
// unquoted; each file word may be quoted independently. All other
// forms keep the ordinary launch decision.
func LinkedOperands() ragel.CookieFragmentComparison {
	const address = `(?i:https?://)[A-Za-z0-9][A-Za-z0-9_./%:+~-]*`
	const option = `(?:-o|-O|--output|--output-document)`
	return ragel.CookieFragmentComparison{
		After: LinkedHead, First: LinkUnknown, MaxBytes: 512,
		Forms: LinkedForms(address, option, `&&`, linkedWords.Receiver),
	}
}

// Mark the value bytes in the same DFA as the surrounding syntax.
// No delimiters or quotes contribute to either raw interval.
func LinkedForms(address, option, link, receiver string) *ragel.ASCIIClassifier {
	const gap = `[ \t]+`
	const pad = `[ \t]*`
	quoted := func(s string) string { return "(?:" + s + "|'" + s + "'|\"" + s + "\")" }
	file := quoted(fragmentFile + `[a-zA-Z0-9_.-]`)
	mark := `['"]?` + fragmentFile
	left := pad + quoted(address) + gap + option + gap
	right := left + file + pad + link + pad + receiver + gap
	return fieldplan.CompileWireForms(right+file, left+mark, right+mark)
}

func LinkedWords() struct{ head, Receiver string } { return linkedWords }

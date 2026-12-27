package secvec

import (
	"regexp"
	"strings"

	"github.com/yaklang/minirehs/ragel"
)

// Preserve all existing fragment IDs, including the detail and suffix
// outputs, when extending the primary classifier with a terminal prefix.
const (
	cookieLinkedHead ragel.FactID = cookieDetachedBody + iota + 1
	cookieLinkUnknown
	cookieLinkEqual
	cookieLinkDifferent
	cookieLinkedPrefix = 1 << (cookieLinkedHead - cookieSimple)
)

// Classify only dictionary constants at construction. Request bytes
// never go through launchExecutable to select this grammar.
var cookieLinkedWords = func() struct{ head, receiver string } {
	var heads, receivers []string
	for _, name := range strings.Split(fragmentPOSIX, "|") {
		switch launchExecutable([]byte(name)) {
		case "transfer":
			heads = append(heads, regexp.QuoteMeta(name))
		case "shell", "php", "ruby", "node", "lua":
			receivers = append(receivers, regexp.QuoteMeta(name))
		}
	}
	// versionedProgram accepts at most three nonempty decimal groups.
	receivers = append(receivers, `(?:pypy|python|perl)(?:[0-9]{1,3}(?:\.[0-9]{1,3}){0,2})?`)
	return struct{ head, receiver string }{fragmentBin + "(?:" + strings.Join(heads, "|") + ")", fragmentBin + "(?:" + strings.Join(receivers, "|") + ")"}
}()

func compileCookiePrimary(forms ...string) *ragel.ASCIIClassifier {
	n := len(forms)
	mask := make([]uint64, n+1)
	for i := 0; i < n; i++ {
		mask[i] = 1 << i
	}
	mask[n] = cookieLinkedPrefix
	p, err := compileWireForms(append(forms, cookieLinkedWords.head+`[ \t]`)...).WithOutputs(mask...)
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
func cookieLinkedOperands() ragel.CookieFragmentComparison {
	const address = `(?i:https?://)[A-Za-z0-9][A-Za-z0-9_./%:+~-]*`
	const option = `(?:-o|-O|--output|--output-document)`
	return ragel.CookieFragmentComparison{
		After: cookieLinkedHead, First: cookieLinkUnknown, MaxBytes: 512,
		Forms: cookieLinkedForms(address, option, `&&`, cookieLinkedWords.receiver),
	}
}

// Mark the value bytes in the same DFA as the surrounding syntax.
// No delimiters or quotes contribute to either raw interval.
func cookieLinkedForms(address, option, link, receiver string) *ragel.ASCIIClassifier {
	const gap = `[ \t]+`
	const pad = `[ \t]*`
	quoted := func(s string) string { return "(?:" + s + "|'" + s + "'|\"" + s + "\")" }
	file := quoted(fragmentFile + `[a-zA-Z0-9_.-]`)
	mark := `['"]?` + fragmentFile
	left := pad + quoted(address) + gap + option + gap
	right := left + file + pad + link + pad + receiver + gap
	return compileWireForms(right+file, left+mark, right+mark)
}

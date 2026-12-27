package secvec

import (
	"strings"

	"github.com/yaklang/minirehs/ragel"
)

// A dequoted sequence of letters cannot contain a path, flags or a
// second word. These are the complete one-word alternatives of the
// shared operation grammar, all shorter than its 24-letter budget.
const cookieSingleNames = "id|whoami|hostname|pwd|groups|env|uname|printenv|ls"

// Three simultaneous forms avoid materializing the spelling. The first
// checks the letters, the second enforces pairing, the last identifies
// balanced spellings with no effective join. Before the first letter any
// number of empty pairs is inert. After that only a single final empty
// pair or a single pair enclosing the entire word can be inert.
func cookieJoinForms(names string) []string {
	const (
		empty = `(?:''|"")`
		marks = `['"]*`
		begin = fragmentJoinPrefix + "?"
	)
	words := strings.Split(names, "|")
	for i, w := range words {
		words[i] = strings.Join(strings.Split(w, ""), marks)
	}
	return []string{
		begin + marks + "(?:" + strings.Join(words, "|") + ")" + marks + fragmentTrim,
		begin + `(?:[A-Za-z]|` + fragmentQuotedPart + `)+` + fragmentTrim,
		begin + empty + `*(?:[A-Za-z]+` + empty + `?|'[A-Za-z]+'|"[A-Za-z]+")` + fragmentTrim,
	}
}

const cookieDetailGuard = 1 // Details require a complete spelling.

func cookieFragmentDetail() ragel.CookieFragmentPlan {
	return ragel.CookieFragmentPlan{
		Forms: compileWireForms(cookieJoinForms(cookieSingleNames)...), First: cookieJoinName,
	}
}

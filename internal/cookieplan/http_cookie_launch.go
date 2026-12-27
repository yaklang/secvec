package cookieplan

import (
	"strings"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// The exclusion applies to a complete, bounded program spelling.
// Paths, names with a version or extension and assignments have different
// grammars. Their absence from the finite vocabulary says nothing.
const fragmentLeading = `source|eval|chroot|busybox|env|timeout|sudo|doas|nohup|exec|command|setsid|builtin|xargs|setpriv`
const FragmentPOSIX = `nc|ncat|netcat|tar|zip|sendmail|git|find|cat|ps|ls|tee|ffmpeg|sed|awk|gawk|convert|magick|soffice|libreoffice|gs|expect|tclsh|sh|ash|bash|dash|ksh|zsh|mksh|csh|tcsh|fish|su|php|ruby|node|nodejs|lua|luajit|Rscript|rscript|curl|wget|dig|nslookup|host|ping|ping6|getent`

var fragmentNative = "cmd|" + fieldplan.NativeNames()

func LaunchPrefixes() ragel.CookiePrefixFilter {
	words := func(s string) []string {
		var keys []string
		for _, word := range strings.Split(s, "|") {
			keys = append(keys, word+" ", word+"\t")
		}
		return keys
	}
	return ragel.CookiePrefixFilter{On: Launch, Exact: words(fragmentLeading + "|" + FragmentPOSIX + "|python|perl|pypy"), FoldASCII: words(fragmentNative)}
}

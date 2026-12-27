package secvec

import (
	"strings"

	"github.com/yaklang/minirehs/ragel"
)

// The exclusion applies to a complete, bounded program spelling.
// Paths, names with a version or extension and assignments have different
// grammars. Their absence from the finite vocabulary says nothing.
const fragmentLeading = `source|eval|chroot|busybox|env|timeout|sudo|doas|nohup|exec|command|setsid|builtin|xargs|setpriv`
const fragmentPOSIX = `nc|ncat|netcat|tar|zip|sendmail|git|find|cat|ps|ls|tee|ffmpeg|sed|awk|gawk|convert|magick|soffice|libreoffice|gs|expect|tclsh|sh|ash|bash|dash|ksh|zsh|mksh|csh|tcsh|fish|su|php|ruby|node|nodejs|lua|luajit|Rscript|rscript|curl|wget|dig|nslookup|host|ping|ping6|getent`
const fragmentNative = `cmd|whoami|ipconfig|systeminfo|hostname|tasklist|quser|qwinsta|qprocess|query|schtasks|net|net1|netstat|sc|reg|dir|type|wmic|msiexec|mshta|hh|rundll32|certutil|bitsadmin|msbuild|pcalua|cdb|mavinject|odbcconf|xwizard|installutil|regsvr32|curl|cscript|wscript|powershell|pwsh`

func cookieLaunchPrefixes() ragel.CookiePrefixFilter {
	words := func(s string) []string {
		var keys []string
		for _, word := range strings.Split(s, "|") {
			keys = append(keys, word+" ", word+"\t")
		}
		return keys
	}
	return ragel.CookiePrefixFilter{On: cookieLaunch, Exact: words(fragmentLeading + "|" + fragmentPOSIX + "|python|perl|pypy"), FoldASCII: words(fragmentNative)}
}

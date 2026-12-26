package secvec

import (
	"math/bits"

	"github.com/yaklang/minirehs/ragel"
)

// The two activation paths share one whole-word classifier. The GraphQL
// and prototype groups retain their case-sensitive alternatives. Events
// are a separate output because only those words can introduce attributes.
var islandWordClasses = [...]uint8{
	ecSQLStrongKw, ecSQLConnKw, ecSQLFuncKw, ecGraphQLKw, ecProtoKw, ecJSSinkKw, ecShellHeadKw, ecShellHeadKw,
}

var islandWords = func() *ragel.LexemePlan {
	cls, err := ragel.CompileASCIIClassifier([]string{
		`(?i:union|rlike|select|having|regexp|waitfor|declare)`,
		`(?i:or|is|and|xor|not|div|mod|from|null|like|case|when|into|where|ilike|between)`,
		`(?i:if|chr|ord|hex|elt|iif|md5|char|cast|user|sleep|ascii|unhex|count|concat|substr|nullif|` +
			`convert|version|pg_sleep|make_set|coalesce|database|benchmark|substring|updatexml|dbms_pipe|` +
			`extractvalue)`,
		`query|mutation|fragment|subscription`,
		`Object|__proto__|prototype|constructor|(?i:class|classloader)`,
		`(?i:eval|exec|atob|alert|popen|fetch|prompt|import|system|assert|confirm|phpinfo|require|` +
			`function|passthru|proc_open|settimeout|shell_exec|execscript|setinterval)`,
		`(?i:id|sh|nc|ls|cmd|cat|env|php|awk|sed|bash|curl|wget|perl|ruby|ping|echo|uname|chmod|entity|` +
			`public|whoami|python|nslookup|stylesheet|powershell)`,
		`(?i:oncut|onaux|onload|onblur|oncopy|ondrag|ondrop|onplay|onshow|onerror|onclick|onfocus|` +
			`oninput|onkeyup|onpaste|onwheel|onclose|onended|onabort|onreset|onchange|onsubmit|ontoggle|` +
			`onscroll|onresize|onselect|onsearch|onmouseover|onmouseenter|onmouseleave|onmousedown|` +
			`onmouseup|onmousemove|onmouseout|onkeydown|onkeypress|ondblclick|onfocusin|onfocusout|` +
			`oncontextmenu|onanimationstart|onanimationend|ontransitionend|onpointerover|onpointerdown|` +
			`onpointerenter|onbeforetoggle)`,
	}, 1024)
	if err != nil {
		panic(err)
	}
	p, err := ragel.CompileLexemePlan("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789", cls)
	if err != nil {
		panic(err)
	}
	return p
}()

func islandWordClass(mask uint64) (uint8, bool) {
	if mask == 0 {
		return ecWord, false
	}
	i := bits.TrailingZeros64(mask)
	return islandWordClasses[i], i == len(islandWordClasses)-1
}

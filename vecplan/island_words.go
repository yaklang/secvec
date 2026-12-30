package vecplan

// IslandWordPatterns declares ordered whole-word classes. The final
// class marks attribute events independently of the activation class.
// Each caller receives its own slice.
func IslandWordPatterns() []string {
	return []string{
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
	}
}

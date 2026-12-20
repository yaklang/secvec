//go:build minirehs_regions

package secvec

import "encoding/binary"

// A cue is a necessary substring of a verifier on the current decoded
// view. It never establishes evidence. Short delimiters take their own
// byte checks, independent of this index.
type peelCue uint32

const (
	cueVM peelCue = 1 << iota
	cueScript
	cuePath
	cueShell
	cueUnion
	cueSQL
	cuePredicate
	cueDatabase
	cueDirect
	cueAction
	cueEmbed
	cueMail
	cueEntity
	cueTag
	cueReceiver
)

type peelSlot struct {
	key   uint32
	kinds peelCue
}

func peelBucket(key uint32) uint32 { return key * 0x9e3779d1 >> 21 }

// Fold even nonletters here. Both sides use the same operation and
// collisions enable the union of the affected verifiers. Only the exact
// recognizers distinguish punctuation, case and token boundaries.
var peelIndex = func() [2048]peelSlot {
	var table [2048]peelSlot
	add := func(k peelCue, literals ...string) {
		for _, s := range literals {
			key := binary.LittleEndian.Uint32([]byte(s)) | 0x20202020
			slot := &table[peelBucket(key)]
			if slot.kinds == 0 {
				slot.key = key
			} else if slot.key != key {
				slot.key = 0
			}
			slot.kinds |= k
		}
	}
	add(cueVM, "@java.", "${jndi:", "#context", "@ognl.", "processbuilder")
	add(cueScript, "javascript:", "vbscript:", "/onerror=", "/onload=")
	add(cuePath, "../.", `..\..`, "etc/", "web-inf", "win.ini", "boot.ini", "ntuser.dat", `users\`, `\windows\`)
	add(cueShell, "whoami", "/bin/", "cmd.exe", "powershell", "cat ", "xp_cmdshell", "getent", "wget", "curl", "ls /etc", "$ifs", "set /a", "rm -rf")
	add(cueUnion, "union")
	add(cueSQL, "json_", "declare @", "from(select")
	add(cuePredicate, " or ", "\nor ", " and ", "waitfor", "pg_sleep", "benchmark", "extractvalue")
	add(cueDatabase, "$where", "$or:", "$ne:", "$gt:", "$gte:", "$lt:", "$lte:", "$regex:", ".insert(", ".find(", ".update(", ".remove(", ".drop(", ".delete", "while(", ":2.5.13.")
	add(cueDirect, "allow_url_include", "scripttimeout", "ev al", "eval", "select *", "=(select", "_memberaccess", "getruntime")
	add(cueAction, "alert", "prompt", "confirm", "eval", "atob", "fetch", "function", "settimeout", "setinterval", "document", "location", "innerhtml", "outerhtml", "throw")
	add(cueEmbed, "<script", "<iframe", "<object", "<embed", "<svg")
	add(cueMail, "\nrcpt", "\nmail", "\nvrfy", "\nexpn", "\nquit", "capability")
	add(cueEntity, "&lt;", "&gt;", "&tab;", "&lpar;", "&rpar;", "&quot;", "&apos;", "&colon;", "&newline;")
	add(cueTag, "<!--#", "<?php", "<!entity", "<#assign")
	add(cueReceiver, "window", "top[", "parent", "self", "frames", "this", "globalthis", "(+{}", "(![]")
	return table
}()

func peekPeelCues(b []byte) peelCue {
	var cues peelCue
	for i := 0; i <= len(b)-4; i++ {
		key := binary.LittleEndian.Uint32(b[i:]) | 0x20202020
		slot := peelIndex[peelBucket(key)]
		if slot.key == key || slot.key == 0 {
			cues |= slot.kinds
		}
	}
	return cues
}

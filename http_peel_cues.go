//go:build minirehs_regions

package secvec

import (
	"encoding/binary"

	"github.com/yaklang/minirehs/ragel"
)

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
	mask  uint32
	kinds peelCue
}

func peelBucket(key uint32) uint32 { return key * 0x9e3779d1 >> 21 }

// Keep the static scanner and the index for transformed bytes on the
// same literal vocabulary. A verifier can use any one of its anchors.
func visitPeelLiterals(add func(peelCue, ...string)) {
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
}

// Only the immediate markup and direct parameter checks use this flag.
// Other recognizers (notably Base64 and percent peeling) must always
// consider their own view, even if no contiguous anchor survived here.
func immediatePeelLiterals() []string {
	const immediate = cueAction | cueShell | cueVM | cueDirect | cueSQL | cueDatabase | cueUnion | cueEmbed | cueEntity
	var words []string
	visitPeelLiterals(func(kind peelCue, literals ...string) {
		if kind&immediate != 0 {
			words = append(words, literals...)
		}
	})
	return append(words, "/onerror=", "/onload=", "&#", "(&(", "(|(")
}

func registerHTTPPeelCues(b *ragel.Builder, f *payloadFlagIDs) {
	f.httpExecutable = b.Flag("http_executable")
	b.RuleFlag(f.httpExecutable, ciLitGroupNoGate(b, immediatePeelLiterals()...))
}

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
				slot.mask = 0xffffffff
			} else if slot.key != key {
				slot.key = 0
				slot.mask = 0
			}
			slot.kinds |= k
		}
	}
	visitPeelLiterals(add)
	return table
}()

func peelHit(key uint32) peelCue {
	// An empty or colliding bucket admits its full set. Only singleton
	// buckets require exact equality of the four folded bytes.
	s := peelIndex[peelBucket(key)]
	var r peelCue
	if s.key == s.mask&key {
		r = s.kinds
	}
	return r
}

func peekPeelCues(b []byte) peelCue {
	var all peelCue
	// Each load covers five consecutive four-byte windows.
	for len(b) >= 8 {
		a := binary.LittleEndian.Uint64(b) | 0x2020202020202020
		all |= peelHit(uint32(a)) | peelHit(uint32(a>>8)) | peelHit(uint32(a>>16)) | peelHit(uint32(a>>24)) | peelHit(uint32(a>>32))
		b = b[5:]
	}
	for len(b) >= 4 {
		all |= peelHit(binary.LittleEndian.Uint32(b) | 0x20202020)
		b = b[1:]
	}
	return all
}

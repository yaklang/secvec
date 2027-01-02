package vecplan

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// Both dictionaries are exact suffixes of a complete spelling, including
// whitespace. Decoded and source ordinals retain independent final states.
func FieldEndings() *ragel.Endings  { return fieldTail }
func TargetEndings() *ragel.Endings { return privateTarget }

var fieldTail = func() *ragel.Endings {
	var suf []ragel.Anchor
	add := func(bit uint8, terms ...string) {
		for _, t := range terms {
			suf = append(suf, ragel.Anchor{Bit: bit, Text: t, FoldASCII: true, Mode: ragel.PrefixSOI})
		}
	}
	addSplit := func(bit uint8, pipeList string) {
		for i := 0; i < len(pipeList); {
			j := i
			for j < len(pipeList) && pipeList[j] != '|' {
				j++
			}
			if j > i {
				add(bit, "."+pipeList[i:j])
			}
			i = j + 1
		}
	}
	addSplit(0, fieldplan.ExecSpellings)
	add(1, ".pug", ".jade")
	add(2, ".php", ".phtml", ".jsp", ".jspx", ".jspf", ".asp", ".aspx", ".ashx", ".asmx", ".asax", ".cgi", ".pl", ".sh", ".cfm", ".cfc", ".war", ".vsi")
	add(3, ".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".woff", ".woff2", ".ttf", ".eot", ".otf", ".mp4", ".mp3", ".webm")
	add(4, "</script>")
	addSplit(5, fieldplan.TailSpellings)
	add(5, ".bz2", ".orig")
	p, err := ragel.CompileEndings(ragel.TrackMaskRaw|ragel.TrackMaskDecoded, 3, 1<<20, suf...)
	if err != nil {
		panic(err)
	}
	return p
}()
var privateTarget = func() *ragel.Endings {
	var suf []ragel.Anchor
	add := func(terms ...string) {
		for _, t := range terms {
			suf = append(suf, ragel.Anchor{Bit: 0, Text: t, FoldASCII: true, Mode: ragel.PrefixSOI})
		}
	}
	add(PrivateTargetSuffixes(false)...)
	p, err := ragel.CompileEndings(ragel.TrackMaskDecoded, 3, 1<<20, suf...)
	if err != nil {
		panic(err)
	}
	return p
}()

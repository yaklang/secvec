package plans

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// Only a closing edge for the matching role consumes a word class.
// Identical bytes in other fields carry no authority over framing.
const (
	nameCookie ragel.Class = 1 << iota
	nameSetCookie
	nameType
	nameLength
	nameTransfer
)

// Header value selectors share a dictionary with vecplan. Keep control
// classes disjoint from the feature tags on ordinary identifiers.
const (
	valueChunked ragel.Class = 1 << (40 + iota)
	valueForm
	valueJSON
	valueMultipart
	valueNoBody
	valueTextPlain
	PartHeaderDisguise
	PartHeaderExec
	PartBodyExecMagic
	PartBodyMediaMagic
)

// ValueChunked exports the compiled exact-token class for Transfer-Encoding: chunked.
const ValueChunked = valueChunked

// These flags belong to one message and are cleared by cursor.Reset.
const (
	HasLength uint64 = 1 << iota
	HasTransfer
	Chunked
	HasMedia
	Form
	JSON
	Multipart
	NoBody
	AmbiguousMedia
	AmbiguousLength
	TextPlain
	ChunkExtension
)

func fields() ragel.Schema {
	var words []ragel.Word
	add := func(class ragel.Class, match ragel.WordMatch, names ...string) {
		for _, name := range names {
			words = append(words, ragel.Word{
				ID: ragel.WordID(len(words) + 1), Text: name, Class: class, Match: match, FoldASCII: true,
			})
		}
	}
	add(nameCookie, ragel.WordExact, "cookie")
	add(nameSetCookie, ragel.WordExact, "set-cookie")
	add(nameLength, ragel.WordExact, "content-length")
	add(nameTransfer, ragel.WordExact, "transfer-encoding")
	add(nameType, ragel.WordExact, "content-type")
	add(valueChunked, ragel.WordExact, "chunked")
	add(valueForm, ragel.WordExact, "application/x-www-form-urlencoded")
	add(valueJSON, ragel.WordExact, "application/json", "text/json", "application/x-ndjson")
	add(valueJSON, ragel.WordSuffix, "+json")
	add(valueMultipart, ragel.WordPrefix, "multipart/")
	add(valueNoBody, ragel.WordExact, "204", "304")
	add(valueNoBody, ragel.WordPrefix, "1")
	add(valueTextPlain, ragel.WordExact, "text/plain")
	return ragel.Schema{Words: words}
}

// A role-specific grammar replaces the default schema. Subscribe to the
// media and transfer tokens here so both Emit and Probe keep their authority.
var headerValuePlan = func() *ragel.GrammarPlan {
	var selectors []ragel.Word
	for _, w := range fields().Words {
		if w.Class&(valueChunked|valueForm|valueJSON|valueMultipart) != 0 {
			selectors = append(selectors, w)
		}
	}
	plan, err := vecplan.CompileSurfaceWords(selectors)
	if err != nil {
		panic(err)
	}
	return plan
}()

var detectorHeaderValuePlan = func() *ragel.GrammarPlan {
	var selectors []ragel.Word
	for _, w := range fields().Words {
		if w.Class&(valueChunked|valueForm|valueJSON|valueMultipart|valueTextPlain) != 0 {
			selectors = append(selectors, w)
		}
	}
	plan, err := vecplan.CompileDetectorSurfaceWords(selectors)
	if err != nil {
		panic(err)
	}
	return plan
}()

var detectorPartHeaderPlan = func() *ragel.GrammarPlan {
	var selectors []ragel.Word
	add := func(class ragel.Class, fold bool, texts ...string) {
		for _, text := range texts {
			selectors = append(selectors, ragel.Word{
				ID: ragel.WordID(len(selectors) + 1), Text: text, Class: class, Match: ragel.WordPrefix, FoldASCII: fold,
			})
		}
	}
	add(PartHeaderDisguise, true, "image/", "text/plain", "application/octet-stream")
	add(PartHeaderExec, true,
		"application/x-httpd-php", "application/x-php", "text/x-php", "application/x-jsp",
		"application/x-sh", "application/x-shellscript", "application/x-executable",
		"application/x-msdownload", "application/x-dosexec", "text/html", "image/svg+xml",
		"application/javascript", "text/javascript",
	)
	plan, err := vecplan.CompileDetectorSurfaceWords(selectors)
	if err != nil {
		panic(err)
	}
	return plan
}()

var detectorPartDataPlan = func() *ragel.GrammarPlan {
	var selectors []ragel.Word
	add := func(class ragel.Class, fold bool, texts ...string) {
		for _, text := range texts {
			selectors = append(selectors, ragel.Word{
				ID: ragel.WordID(len(selectors) + 1), Text: text, Class: class, Match: ragel.WordPrefix, FoldASCII: fold,
			})
		}
	}
	add(PartBodyExecMagic, false, "\x7fELF", "MZ", "#!/")
	add(PartBodyExecMagic, true, "<?php", "<?=", "<%", "<script", "<svg")
	add(PartBodyMediaMagic, false, "\x89PNG\r\n\x1a\n", "\xff\xd8\xff", "GIF87a", "GIF89a", "%PDF-1.", "PK\x03\x04", "RIFF", "\x1f\x8b\x08")
	plan, err := vecplan.CompileDetectorSurfaceWords(selectors)
	if err != nil {
		panic(err)
	}
	return plan
}()

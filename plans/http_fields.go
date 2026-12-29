package plans

import "github.com/yaklang/minirehs/ragel"

// Only a closing edge for the matching role consumes a word class.
// Identical bytes in other fields carry no authority over framing.
const (
	nameCookie ragel.Class = 1 << iota
	nameSetCookie
	nameType
	nameLength
	nameTransfer
	valueChunked
	valueForm
	valueJSON
	valueMultipart
	valueNoBody
)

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
	return ragel.Schema{Words: words}
}

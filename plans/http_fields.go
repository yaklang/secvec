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
	nameEncoding
	nameDisposition
	paramLabel
	paramFilename
	paramExtended
	nameCredential
)

// Header value selectors share a dictionary with vecplan. Keep control
// classes disjoint from the feature tags on ordinary identifiers.
const (
	valueChunked ragel.Class = 1 << (40 + iota)
	valueForm
	valueJSON
	valueMultipart
	valueNoBody
	valueGzip
	valueDeflate
	valueIdentity
	valueFormSections
	valueXML
	valueHTTP1
	valuePlainJSON
	valueJSONLines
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
	HasEncoding
	EncodingGzip
	EncodingDeflate
	EncodingIdentity
	EncodingConflict
	RepeatedLength
	MalformedName
	AmbiguousTarget
	InvalidSegment
	InvalidTrailer
	FramingTrailer
	partHasFile
	partHasType
	partIsJSON
	partTypeConflict
	partHasName
	partMalformed
	RequiresLabel
	MarkupEntity
	badRequestLine
	versionOne
	lineCommitted
	bareLineFeed
	InvalidDocument
	plainJSON
	lineJSON
	sequenceDocuments
	allowBareNames
	allowQuotedTokens
	acceptSequence
	acceptBare
	acceptSingle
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
	add(nameDisposition, ragel.WordExact, "content-disposition")
	add(paramLabel, ragel.WordExact, "name")
	add(paramFilename, ragel.WordExact, "filename")
	add(paramExtended, ragel.WordExact, "filename*")
	add(nameCookie, ragel.WordExact, "cookie")
	add(nameSetCookie, ragel.WordExact, "set-cookie")
	add(nameLength, ragel.WordExact, "content-length")
	add(nameEncoding, ragel.WordExact, "content-encoding")
	add(nameTransfer, ragel.WordExact, "transfer-encoding")
	add(nameType, ragel.WordExact, "content-type")
	add(valueGzip, ragel.WordExact, "gzip", "x-gzip", "identity, gzip", "gzip, identity")
	add(valueDeflate, ragel.WordExact, "deflate", "x-deflate", "identity, deflate", "deflate, identity")
	add(valueIdentity, ragel.WordExact, "identity")
	add(valueChunked, ragel.WordExact, "chunked")
	add(valueForm, ragel.WordExact, "application/x-www-form-urlencoded")
	add(valueJSON|valuePlainJSON, ragel.WordExact, "application/json", "text/json")
	add(valueJSON|valueJSONLines, ragel.WordExact, "application/x-ndjson", "application/ndjson", "application/x-json-stream")
	add(valueJSON, ragel.WordExact, "application/csp-report")
	add(valueJSON, ragel.WordSuffix, "+json")
	add(valueXML, ragel.WordSuffix, "+xml")
	add(valueXML, ragel.WordExact, "text/xml", "application/xml")
	add(valueMultipart, ragel.WordPrefix, "multipart/")
	add(valueFormSections, ragel.WordExact, "multipart/form-data")
	add(valueNoBody, ragel.WordExact, "204", "304")
	add(valueNoBody, ragel.WordPrefix, "1")
	add(nameCredential, ragel.WordExact, "authorization")
	add(valueHTTP1, ragel.WordExact, "HTTP/1.0", "HTTP/1.1")
	return ragel.Schema{Words: words}
}

// A role-specific grammar replaces the default schema. Subscribe to the
// media and transfer tokens here so both Emit and Probe keep their authority.
var headerValuePlan = func() *ragel.GrammarPlan {
	var selectors []ragel.Word
	for _, w := range fields().Words {
		if w.Class&(valueChunked|valueForm|valueJSON|valueMultipart|valueGzip|valueDeflate|valueIdentity|valueFormSections|valueXML) != 0 {
			selectors = append(selectors, w)
		}
	}
	plan, err := vecplan.CompileSurfaceWords(selectors)
	if err != nil {
		panic(err)
	}
	return plan
}()

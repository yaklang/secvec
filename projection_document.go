package secvec

import "github.com/yaklang/minirehs/ragel"

const (
	projectionDisposition uint64 = 1 << iota
	projectionForm
	projectionActive
	projectionDoctype
	projectionPublic
	projectionEmbedded
	projectionEscapeLead
	projectionHexVersion
	projectionClassAuth
	projectionRuntime
	projectionFooter
	projectionFrame
)

var projectionDocumentTerms = compileTermGroups([][]string{
	{"content-disposition:"}, {"form-data"},
	{"set-cookie:", "location:", "http/1.1 ", "http/1.0 ", "access-control-allow-origin:", "x-xss-protection:", "refresh:"},
	{"<!doctype"}, {`public "-//`},
	{"<!entity", "xi:include", "file:", "gopher:", "php:", "expect:", "jar:", "netdoc:"},
	{"\\u", "%u", "%25u", "%c", "%d", "%e", "%f", "%25c", "%25d", "%25e", "%25f", "&#"},
	{"0005"},
	{"eyJ", "*)(", ")(|(", ")(&("},
	{"runtime.", "org.apache.commons.collections"},
	{"GBMB"},
	{"<iframe"},
})

// Short punctuation has no Teddy literal. Use prefix DFAs on the
// relevant view only. High bytes on that view always require a separate
// policy decision and may not be excluded by an ASCII-only observer.
func boundaryPrefixes(track ragel.TrackMask, expressions ...string) *ragel.TrackClassifier {
	c, err := ragel.CompileASCIIClassifier(expressions, 128)
	if err != nil {
		panic(err)
	}
	p, err := ragel.CompileTrackClassifier(c, track, (1<<len(expressions))-1)
	if err != nil {
		panic(err)
	}
	return p
}

const (
	prefixColon uint64 = 1 << iota
	prefixOpenSlash
)

var destinationPrefix = boundaryPrefixes(ragel.TrackMaskRaw, `[^\x3a]{0,32}:`, `/[\x00-\x20/]`)

// A trailing percent or percent plus a single digit cannot span an escape.
var decodedInterior = boundaryPrefixes(ragel.TrackMaskDecoded, `[^%]*%[\x00-\x7f]{2}`)

// The MIME wire grammar trims exactly SP, HTAB, CR and LF. A candidate
// must have a non-padding byte at offset >=31 from its first dash.
// The automaton dies on the first incompatible byte. It has no EOF
// replay, bounded or otherwise, even for a long run of leading padding.
func registerProjectionDocuments(b *ragel.Builder, f *payloadFlagIDs) {
	b.ObserveMasks(projectionDocumentTerms.LiteralMask)
	for _, q := range []*ragel.TrackClassifier{destinationPrefix, decodedInterior} {
		if err := b.ObserveClassifier(q); err != nil {
			panic(err)
		}
	}
	f.multipartSpan = b.ObservationFlag()
	b.DefineParallelDFA("projection_mime_wire", true, func(d *ragel.ParallelDFABuilder) {
		const padding = " \t\r\n"
		first := d.Start()
		second := d.NewState("dash")
		d.OnSet(first, padding, first)
		d.OnByte(first, '-', second)
		at := d.NewState("wire")
		d.OnByte(second, '-', at)
		for width := 2; width < 31; width++ {
			next := d.NewState("")
			d.OnAny(at, next)
			at = next
		}
		d.OnSet(at, padding, at)
		accepted := d.NewState("complete")
		d.OnDefault(at, accepted, ragel.EffectSetFlag(f.multipartSpan))
	})
}

type projectionDocument struct {
	multipart, publicType bool
}

func projectedDocument(term uint64, span bool) projectionDocument {
	return projectionDocument{
		multipart:  span && term&(projectionDisposition|projectionForm|projectionActive) == projectionDisposition|projectionForm,
		publicType: term&(projectionDoctype|projectionPublic|projectionEmbedded) == projectionDoctype|projectionPublic,
	}
}

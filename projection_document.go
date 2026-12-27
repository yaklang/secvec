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

// The MIME wire grammar trims exactly SP, HTAB, CR and LF. A candidate
// must have a non-padding byte at offset >=31 from its first dash.
// The automaton dies on the first incompatible byte. It has no EOF
// replay, bounded or otherwise, even for a long run of leading padding.
func registerProjectionDocuments(b *ragel.Builder, f *payloadFlagIDs) {
	b.ObserveMasks(projectionDocumentTerms.LiteralMask)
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

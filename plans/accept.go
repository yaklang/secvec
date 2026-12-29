package plans

import "github.com/yaklang/minirehs/ragel"

// The two automata share the property cursor. Keeping name length separate
// avoids multiplying every media, parameter and quoted-list state by 127.
var acceptRange, acceptTooWide = func() (*ragel.ASCIIClassifier, *ragel.ASCIIClassifier) {
	const (
		ws      = "[ \t]*"
		name    = "[a-z0-9][a-z0-9+._-]*"
		subtype = "(?:" + name + "|[*])"
		media   = "(?:[*]/[*]|(?:image|text|application|audio|video|font|model|message|multipart|haptics)/" + subtype + ")"
		weight  = "q=(?:0(?:[.][0-9]{0,3})?|1(?:[.]0{0,3})?)"
		semi    = ws + ";" + ws
		codec   = ws + name + ws
		codecs  = codec + "(?:," + codec + ")*"
		av      = "(?:audio|video)/" + subtype + semi + "codecs=(?:" + name + "|'" + codecs + "'|\"" + codecs + "\")"
		signed  = "application/signed-exchange" + semi + "v=b3"
		item    = ws + "(?:" + media + "|" + av + "|" + signed + ")(?:" + semi + weight + ")?" + ws
		list    = "(?i:" + item + "(?:," + item + ")*)"
		// In a valid list only a subtype or codec can have a 128-byte run.
		wide = ".*[A-Za-z0-9+._-]{128}.*"
	)
	compile := func(expr string) *ragel.ASCIIClassifier {
		p, err := ragel.CompileASCIIClassifier([]string{expr}, 512)
		if err != nil {
			panic(err)
		}
		return p
	}
	return compile(list), compile(wide)
}()

// AcceptColumn declares the request's media-range list, including weights,
// codec-list quoting and signed-exchange versions.
func AcceptColumn() ragel.PropertySelection {
	return ragel.PropertySelection{Role: HeaderAccept, Form: acceptRange, Prefix: acceptTooWide}
}

// AcceptNegotiation checks a standalone field value without framing. For a
// framed request use HeaderParameterCandidate with the completed column.
func AcceptNegotiation(value []byte) bool {
	forms, wide := acceptRange.ClassifyWithOpaque(value, acceptTooWide, 0)
	return forms != 0 && wide == 0
}

// HeaderParameterCandidate describes whether a marked field needs parameter
// interpretation. It cannot establish that the value is safe. The caller
// supplies the column for this line before advancing the header cursor.
func HeaderParameterCandidate(f *ragel.PropertyLine, cols *ragel.PropertyColumns) bool {
	if f == nil {
		return false
	}
	switch f.Role {
	case HeaderAccept:
		if f.ValueTags&MarkParameter == 0 {
			return false
		}
		if cols == nil {
			return true
		}
		r, ok := cols.Result()
		return !ok || r.Role != HeaderAccept || r.End-r.Start != f.ValueEnd-f.ValueStart ||
			r.Status&(ragel.Invalid|ragel.Partial|ragel.Overflow) != 0 || r.Forms == 0 || r.Prefix != 0
	case HeaderParameter, HeaderConnection, HeaderTE:
		return f.ValueTags&MarkParameter != 0
	}
	return true
}

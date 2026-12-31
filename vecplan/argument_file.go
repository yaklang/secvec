package vecplan

import "github.com/yaklang/minirehs/ragel"

// The closed document dialect is narrower than HTTP framing. Only a
// canonical request target or a recognized status phrase can open it.
const (
	FileRetrieval uint64 = 1 << iota
	FileSubmission
	FileResponse
	FileRedirect
	FileNoContent
)

func DocumentStartForms() (*ragel.ASCIIClassifier, error) {
	const version = `HTTP/1\.[01]`
	const target = `[a-zA-Z0-9_./?=&%+-]`
	return ragel.CompileASCIIClassifier([]string{
		`(?:GET /` + target + `+|HEAD /` + target + `*) ` + version + `\r\n`,
		`(?:POST|PUT|PATCH) /` + target + `* ` + version + `\r\n`,
		version + ` (?:200 OK|201 Created|202 Accepted)\r\n`,
		version + ` (?:301 Moved Permanently|302 Found|303 See Other|307 Temporary Redirect|308 Permanent Redirect)\r\n`,
		version + ` 204 No Content\r\n`,
	}, 256)
}

func DocumentFileName() (*ragel.SpellingPlan, error) {
	forms, err := ragel.CompileASCIIClassifier([]string{`[A-Za-z0-9_-]+\.(?i:txt)`}, 24)
	if err != nil {
		return nil, err
	}
	p, err := ragel.CompileTextPlan(ragel.TextSpec{Forms: forms})
	if err != nil {
		return nil, err
	}
	return ragel.CompileSpelling("", p)
}

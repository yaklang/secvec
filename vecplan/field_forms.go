package vecplan

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// The standalone and track contracts share immutable classifier instances.
func AddressForms() *ragel.ASCIIClassifier      { return addressForms }
func SelectionForms() *ragel.ASCIIClassifier    { return selectionForms }
func ScalarHeads() *ragel.ASCIIClassifier       { return scalarHeads }
func ResourcePathForms() *ragel.ASCIIClassifier { return httpResPathPrefixClass }

// An address is eligible only for a complete mailbox and a permitted
// terminal label. The second output suppresses all excluded suffixes
// in the same traversal, even on names with multiple labels.
var addressForms = fieldplan.CompileWireForms(
	`[A-Za-z0-9_](?:[a-zA-Z0-9+._-]*[a-zA-Z0-9_+-])?@[a-zA-Z0-9][a-zA-Z0-9-]*(?:\.[a-zA-Z0-9-]+)*\.[a-zA-Z]{2,12}`,
	`[a-zA-Z0-9+._@-]*\.(?:`+fieldplan.ExecExtensions+`|(?i:local|localhost|internal))`,
)

// An HTTP field and a standalone diagnostic have different alphabets.
// Both forms and their vetoes consume the same bytes. The grammar does
// not turn a complete document into an admission or suppression decision.
const (
	selectionStart = `[ \t\r\n]*(?:\{|(?i:query|mutation|subscription|fragment))`
	selectionItem  = `[a-zA-Z0-9_ \t\r\n!,():@{}-]|\$[a-zA-Z_]|\.\.\.`
	layoutEscape   = `\\[nrt]|\\"\\"`
)

var selectionForms = fieldplan.CompileWireForms(
	selectionStart+`(?:`+selectionItem+`)*`,
	selectionStart+`(?:`+selectionItem+`|`+layoutEscape+`)*`,
	`(?:query[ {\n]|fragment )[a-zA-Z0-9_ \t\r\n,{}]*`,
)

var scalarHeads = fieldplan.CompileWireForms(
	"[a-zA-Z][a-zA-Z0-9_$]{0,15}/",
	"[a-zA-Z][a-zA-Z0-9_$]{1,15}:/",
	"(?i:phar://)",
	"(?i:eyj)",
	"(?i:http/)",
	"[ \t-\r]*(?i:new[ \t-\r]|javascript:|vbscript:)",
)

var httpResPathPrefixClass = func() *ragel.ASCIIClassifier {
	c, err := ragel.CompileASCIIClassifier([]string{
		`(?i:/tmp/sess_|(?:/var)?/run/docker\.sock|/var/run/secrets/kubernetes\.io/serviceaccount/|/proc/(?:self|[0-9]+)/|\\etc\\(?:passwd|shadow)|c:\\windows\\)`,
		`(?i:(?:php|phar|expect|zip|compress\.zlib|bzip2|ogg|rar|ftp|ftps)://|jar:|file:///(?:etc/(?:passwd|shadow|hosts)|proc/self/|var/run/docker\.sock|c:/windows/))`,
	}, 1024)
	if err != nil {
		panic(err)
	}
	return c
}()

var commentSQLPathClassifier = func() *ragel.ASCIIClassifier {
	const (
		gap        = `/\*\*/`
		predicate  = `(?:and|or|xor)` + gap + `[0-9]+(?:=|<>|!=|[<>]=?)[0-9]+`
		projection = `union` + gap + `(?:all` + gap + `)?select` + gap + `[0-9]+(?:,[0-9]+)*`
	)
	c, err := ragel.CompileASCIIClassifier([]string{
		`(?i:/(?:[a-z0-9_-]+/)*[0-9]+` + gap + `(?:` + predicate + `|` + projection + `))`,
	}, 512)
	if err != nil {
		panic(err)
	}
	return c
}()

const completeTracks = ragel.TrackMaskRaw | ragel.TrackMaskDecoded

// The first scalar head ends with a slash. Accept it only when an
// actual follower proves that this spelling is a product token.
var productPrefix = func() *ragel.TrackClassifier {
	p, err := ragel.CompileGuardedPrefixes(scalarHeads, completeTracks, 1, [4]uint64{1<<'*' | 1<<'/'})
	if err != nil {
		panic(err)
	}
	return p
}()

func trackForms(c *ragel.ASCIIClassifier, mask ragel.TrackMask, prefix uint64) *ragel.TrackClassifier {
	v, e := ragel.CompileTrackClassifier(c, mask, prefix)
	if e != nil {
		panic(e)
	}
	return v
}

// FieldClasses holds the classifiers submitted by the field plan. The
// protocol declares its header alphabets; all other rules are view-local.
type FieldClasses struct {
	Address, Selection, CommentPath, Resource, Product, Agent, Hint *ragel.TrackClassifier
}

func CompileFieldClasses(agent, hint *ragel.ASCIIClassifier) FieldClasses {
	return FieldClasses{
		Address:     trackForms(addressForms, completeTracks, 0),
		Selection:   trackForms(selectionForms, completeTracks, 0),
		CommentPath: trackForms(commentSQLPathClassifier, completeTracks, 0),
		Resource:    trackForms(httpResPathPrefixClass, completeTracks, 3),
		Product:     productPrefix,
		Agent:       trackForms(agent, ragel.TrackMaskRaw, 0),
		Hint:        trackForms(hint, ragel.TrackMaskRaw, 0),
	}
}

func (c FieldClasses) Declare(b *ragel.Builder) error {
	for _, p := range [...]*ragel.TrackClassifier{c.Address, c.Selection, c.CommentPath, c.Resource, c.Product, c.Agent, c.Hint} {
		if e := b.ObserveClassifier(p); e != nil {
			return e
		}
	}
	return nil
}

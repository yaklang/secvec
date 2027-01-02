package plans

import "github.com/yaklang/minirehs/ragel"

// PartLayout separates framing evidence from authority to bind file roles.
// A framed record quoted in explicit plain text still has a structure, but
// cannot turn the containing message into an upload.
type PartLayout uint8

const (
	NoParts PartLayout = iota
	EnvelopeParts
	EmbeddedParts
)

func (v BodyFacts) PartLayout(marker bool, width int) PartLayout {
	if multi, ok := v.Get(EntityMultipart); ok && multi {
		return EnvelopeParts
	}
	if !marker || width <= 16 {
		return NoParts
	}
	if plain, ok := v.Get(EntityPlainText); ok && plain {
		return EmbeddedParts
	}
	return EnvelopeParts
}

// MultipartProjection reports whether a consumer needs part boundaries.
// Role-only callers do not bind fields from an embedded text example.
func (v BodyFacts) MultipartProjection(marker bool, width int, model bool) bool {
	kind := v.PartLayout(marker, width)
	return kind == EnvelopeParts || kind == EmbeddedParts && model
}

// media spellings and entity activation are distinct. request and
// response may use the same word in different projections.
const (
	EntityJSON ragel.FactID = iota + 1
	EntityRPC
	EntityMultipart
	EntityGraphQL
	EntityContainer
	EntityForm
	EntityHTML
	EntityDump
	EntityPlainText
)

func entityRules(response bool) []ragel.Production {
	has := func(flags ragel.Class) ragel.Condition { return ragel.HasMedia(flags) }
	if response {
		return []ragel.Production{
			ragel.When(EntityHTML, has(CTRawHTML)),
			ragel.When(EntityJSON, ragel.AllOf(has(CTRawJSON), ragel.Not(ragel.Ref(EntityHTML)))),
			ragel.When(EntityDump, has(CTRawDump)),
		}
	}
	return []ragel.Production{
		ragel.When(EntityJSON, has(CTRawJSON)),
		ragel.When(EntityRPC, has(CTRawRPC)),
		ragel.When(EntityMultipart, has(CTMultipartBody)),
		ragel.When(EntityPlainText, has(CTText)),
		ragel.When(EntityGraphQL, ragel.AllOf(has(CTRawGraphQL), ragel.Not(ragel.Ref(EntityJSON)))),
		ragel.When(EntityContainer, has(CTJSON|CTLines)),
		ragel.When(EntityForm, has(CTRawForm)),
	}
}

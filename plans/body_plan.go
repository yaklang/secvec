package plans

import "github.com/yaklang/minirehs/ragel"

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

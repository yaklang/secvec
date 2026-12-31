package vecplan

import (
	"sync"

	"github.com/yaklang/minirehs/ragel"
)

// The assignment and document plans share the same complete-key predicate.
// Its output belongs to the spelling of the member, not a substring of a value.
const AuthorityKey uint64 = 1

var authorityNames = sync.OnceValues(func() (*ragel.SpellingPlan, error) {
	keys, err := ragel.CompileASCIIClassifier([]string{
		"(?i:role|roles|user_role|access_level|account_role|scope|permissions?|privileges?|group|type|level|tier)",
	}, 192)
	if err != nil {
		return nil, err
	}
	text, err := ragel.CompileTextPlan(ragel.TextSpec{Forms: keys})
	if err != nil {
		return nil, err
	}
	return ragel.CompileSpelling("", text)
})

// DocumentMemberRoles requests authority roles from a dedicated container
// declaration. This leaves the shared protocol plan unchanged.
func DocumentMemberRoles(records *ragel.JSONContainerPlan) (*ragel.JSONContainerPlan, error) {
	names, err := authorityNames()
	if err != nil {
		return nil, err
	}
	return records.WithKeySpelling(names)
}

// ArgumentAssignments specializes a form reader for the authority grammar.
// Matching is conditional on a complete key. The value DFA consumes the
// same transition sequence as the assignment vocabulary.
func ArgumentAssignments(fields *ragel.FormPlan) (*ragel.FormPlan, error) {
	names, err := authorityNames()
	if err != nil {
		return nil, err
	}
	const high = "(?:admin|administrator|root|superuser|system|owner)"
	const low = "(?:user|guest|member|reader|viewer|read|editor|staff|anon|anonymous|normal)"
	const sep = "(?:,|%2c)"
	values, err := ragel.CompileASCIIClassifier([]string{
		"(?i:" + high + sep + low + "|" + low + sep + high + ")",
	}, 512)
	if err != nil {
		return nil, err
	}
	return fields.WithKeySpelling(names).WithValueForms(AuthorityKey, values)
}

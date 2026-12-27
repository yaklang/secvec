package fieldplan

import (
	"regexp"
	"strings"

	"github.com/yaklang/minirehs/ragel"
)

// Cookie and form values share the assignment grammar. The transport
// chooses the field boundary and the meaning of '+'.
var objectAssignments = func() *ragel.EncodedObjectPlan {
	p, err := ragel.CompileEncodedObjectPlan(ragel.EncodedObjectSpec{
		Prefix: "on", MinSingle: 24, MinRepeated: 40, Limit: MaxArgumentBytes,
		SingleVeto: "(", RepeatedVeto: "%+()<>\\;",
	})
	if err != nil {
		panic(err)
	}
	return p
}()

var recordKeyParts = []string{"alg", "jku", "x5u", "kid", "oast"}

// The identifier and Cookie compilers consume the same escaped dictionary.
var prototypeTerms, prototypePattern = func() ([]string, string) {
	terms := make([]string, len(prototypeLiterals))
	escaped := make([]string, len(terms))
	for i, p := range prototypeLiterals {
		terms[i], escaped[i] = p.Text, regexp.QuoteMeta(p.Text)
	}
	return terms, strings.Join(escaped, "|")
}()

func ObjectAssignments() *ragel.EncodedObjectPlan { return objectAssignments }

func RecordKeyParts() []string { return append([]string(nil), recordKeyParts...) }

func PrototypeTerms() []string { return append([]string(nil), prototypeTerms...) }

func PrototypePattern() string { return prototypePattern }

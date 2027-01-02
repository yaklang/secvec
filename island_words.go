package secvec

import (
	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// The two activation paths share one whole-word classifier. The GraphQL
// and prototype groups retain their case-sensitive alternatives. Events
// are a separate output because only those words can introduce attributes.
var islandWordClasses = [...]uint8{
	ecSQLStrongKw, ecSQLConnKw, ecSQLFuncKw, ecGraphQLKw, ecProtoKw, ecJSSinkKw, ecShellHeadKw, ecShellHeadKw,
}

var islandIdentifiers = compileIslandIdentifiers()

func compileIslandIdentifiers() *morpheme.IdentifierPlan {
	p, err := morpheme.CompileIdentifierPlan(vecplan.IslandWordPatterns())
	if err != nil {
		panic(err)
	}
	return p
}

// IslandLexicon holds an independent pair of immutable plans for
// comparing standalone and shared field delivery. Class IDs are local
// to this declaration. Attribute events are independent of class IDs.
type IslandLexicon struct {
	Identifiers                                                                       *morpheme.IdentifierPlan
	Activation                                                                        *ragel.ActivationPlan
	Word, SQLStrong, SQLConnector, SQLFunction, GraphQL, Prototype, JSSink, ShellHead uint8
}

// CompileIslandLexicon compiles the same vocabulary and activation table
// as the detector without exposing its reader or mutable workspace.
// Compile once per offline comparison, outside the field loop.
func CompileIslandLexicon() IslandLexicon {
	ids := compileIslandIdentifiers()
	return IslandLexicon{
		Identifiers: ids, Activation: compileIslandActivation(ids),
		Word: ecWord, SQLStrong: ecSQLStrongKw, SQLConnector: ecSQLConnKw, SQLFunction: ecSQLFuncKw,
		GraphQL: ecGraphQLKw, Prototype: ecProtoKw, JSSink: ecJSSinkKw, ShellHead: ecShellHeadKw,
	}
}

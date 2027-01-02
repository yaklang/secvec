package vecplan

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

var (
	formNames     = compileFieldNames(fieldplan.CommonNameWords(), " \t/%=<>'\"\x60\x24{}();|\\")
	jsonNames     = compileFieldNames(nil, "<>'\"\x60\x24{}();|\\")
	metadataNames = compileFieldNames(fieldplan.CommonNameWords(), "")
)

func compileFieldNames(words []string, special string) *ragel.NamePlan {
	p, err := ragel.CompileNamePlan(ragel.NameSpec{Contains: words, Exact: fieldplan.CommonReserved(), Special: special})
	if err != nil {
		panic(err)
	}
	return p
}

func FormNames() *ragel.NamePlan { return formNames }

func JSONNames() *ragel.NamePlan { return jsonNames }

func MetadataNames() *ragel.NamePlan { return metadataNames }

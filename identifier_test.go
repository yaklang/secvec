package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

func compileIdentifierPlan(t *identRejectTable) *ragel.WordPlan { return fieldplan.WordPlan(t) }

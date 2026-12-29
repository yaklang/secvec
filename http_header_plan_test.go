package secvec

import (
	"github.com/yaklang/secvec/plans"
)

// Reference projections operate only in tests.
var (
	hostDelimiters            = headerDelimiters("'\"${}<>;/\\@")
	headerValueDelimiters     = headerDelimiters(plans.HeaderValueBytes)
	headerStatementDelimiters = headerDelimiters("<>'\"`${}();|\\%@")
	headerQuotedDelimiters    = headerDelimiters("<>'`${}()\\|%@")
	headerParameterDelimiters = headerDelimiters("<>'\"`${}();|\\=%@")
)

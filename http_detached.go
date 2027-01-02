package secvec

import (
	"github.com/yaklang/minirehs/ragel"
)

// Only consumers of detailed value statistics attach this subscription.
// A rank decision can use a projected ticket only after its required
// payload and value facts have both been committed for the same span.
type rankedValueDetails interface {
	subscribeForm(*ragel.FormProjection) error
	subscribeList(*ragel.ListProjection) error
	measureValue(id, ordinal, start, end int) (ok, same bool)
}

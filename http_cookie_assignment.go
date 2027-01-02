//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
)

// The telemetry syntax admits dots in a key and uses a different
// fingerprint from regular form fields. Both are projected at the same
// key transition. Values retain their exact on-the-wire spelling.
var cookieAssignmentPlan = func() *ragel.FormPlan {
	var table [256]byte
	for i := range table {
		table[i] = byte(i) | 0x20
	}
	return formFields.WithAssignments(fieldAssignments.WithKeyMap(table))
}()

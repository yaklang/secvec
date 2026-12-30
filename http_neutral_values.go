//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/secvec/internal/fieldpool"
)

// Capacity is measured in scanner lanes, never in input bytes.
var _ [fieldpool.MemoLanes - httpScanLanes]struct{}
var _ [httpScanLanes - fieldpool.MemoLanes]struct{}

type valueMemo struct{ fieldpool.Memo }

func (c *valueMemo) reset() { c.Reset() }
func (c *valueMemo) consume(i int) (int, bool) {
	if c == nil {
		return -1, false
	}
	return c.Consume(i)
}

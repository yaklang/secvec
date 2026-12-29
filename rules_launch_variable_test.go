package secvec

import (
	"testing"
)

func TestNativeArgumentBoundaries(t *testing.T) {
	for _, v := range []string{"net^ user", "n^et user", "net^ user^ preview"} {
		if !escapedNativeProgram([]byte(v)) {
			t.Errorf("lost operation %q", v)
		}
	}
	for _, v := range []string{"net^ note", "net^ ", "net^&user", "net^|user", "net^^ user", "net^ user^ invalid^ extra", "'net^ user'", "net^  user"} {
		if escapedNativeProgram([]byte(v)) {
			t.Errorf("incorrect word boundary %q", v)
		}
	}
}

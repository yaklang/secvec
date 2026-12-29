//go:build minirehs_regions

package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/secvec/plans/cookie"
)

func TestCookieRoleEvidenceDetached(t *testing.T) {
	for _, screen := range []bool{false, true} {
		b := &httpParamBatch{regions: &httpRegionBudget{screen: screen}, views: &httpParamViews{}}
		b.init()
		src := []byte("BareFragment  ; =nonehere; namewhole=example; prototype=position; separate_key=ordinary; another_key=abc\xffdef; pad_key=left right   ; a1=" + strings.Repeat("w", 2048) + "; a2=" + strings.Repeat("x", 2049) + "; a3=" + strings.Repeat("y", 4096) + "; a4=" + strings.Repeat("z", 4097))
		extractCookiePairs(src, nil, "", b, 52)
		b.flushIdentifiers()
		var checked, over int
		for i, v := range b.rawSlices {
			f := &b.views.fields[i]
			flags, _ := cookieplan.ScreenFields().ProjectSpelling(v)
			if len(v) > cookieplan.RoleFormLimit {
				if f.cookieRoleFlags != 0 {
					t.Fatal("flags beyond the role budget")
				}
				over++
				continue
			}
			if f.cookieRoleFlags != uint32(flags)|uint32(formChecked) {
				t.Fatalf("screen=%v slot %d width %d: role proof %x vs %x", screen, i, len(v), f.cookieRoleFlags, flags)
			}
			if len(v) > 2048 && f.wireForm != 0 {
				t.Fatal("wider proof leaked into sparse admission")
			}
			checked++
		}
		if checked < 6 || over == 0 {
			t.Fatal("insufficient coverage", checked, over)
		}
		clear(src)
		var w HTTPRegionWorkspace
		for i, v := range b.rawSlices {
			f := &b.views.fields[i]
			if len(v) < 6 || len(v) > cookieplan.RoleFormLimit || f.truncated {
				continue
			}
			w.prepareFieldRole(b.slots[i], f, v)
			if f.wireForm != uint16(f.cookieRoleFlags) || f.cookieHead != cookieLeadFacts(f.cookieRoleFlags>>16) {
				t.Fatalf("role %d borrowed modified bytes", i)
			}
		}
	}
}

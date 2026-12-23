package secvec

import (
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/secvec/morpheme"
)

func TestMorphemeTextPartOwnership(t *testing.T) {
	const form = "--Marker73\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nBlue sky today\r\n--Marker73--\r\n"
	var o islandObserver
	for _, text := range []string{form, strings.ReplaceAll(form, "Marker73", "--PhaseKind"), strings.TrimSuffix(form, "\r\n")} {
		for _, mode := range []morpheme.InputMode{morpheme.ModeQuery, morpheme.ModeForm} {
			raw := url.QueryEscape(text)
			w := o.read([]byte(raw), mode)
			if textRecordRole(w) != 1 || !settingsVote(w, Dim2xSubCRLFHeaderSplit) || settingsVote(w, DimPrimSensitivePath) {
				t.Errorf("part lost in mode %d, role %d", mode, textRecordRole(w))
			}
		}
	}
	for _, bad := range []string{
		form + form, form + "next", strings.Replace(form, "Marker73", "Marker74", 1),
		strings.Replace(form, "Marker73", "marker73", 1), strings.Replace(form, "--Marker", "---Marker", 1),
		strings.Replace(form, "name=", "filename=", 1), strings.Replace(form, "name=", "name==", 1),
		strings.Replace(form, "\r\n\r\n", "\r\nExtra: text\r\n\r\n", 1),
		strings.Replace(form, "Blue sky", "Blue; sky", 1), strings.Replace(form, "sky", "sky\r\nNext: bar", 1),
		strings.Replace(form, "sky", "<note>", 1), strings.Replace(form, "\r\n", "\n", 1),
		strings.Replace(form, "name=", "name=\t", 1),
	} {
		w := o.read([]byte(url.QueryEscape(bad)), morpheme.ModeQuery)
		if textRecordRole(w) != 0 || settingsVote(w, Dim2xSubCRLFHeaderSplit) {
			t.Errorf("invalid envelope %q", bad)
		}
	}
	var v PVec2x
	v[Dim2xSubCRLFHeaderSplit], v[Dim2xMultiPrimConfirm] = 1, 1
	if !loneRecordSignal(&v, Dim2xSubCRLFHeaderSplit) {
		t.Fatal("lost single family")
	}
	for _, d := range []int{DimPrimTautology, DimPrimSensitivePath, Dim2xSubURLAuthorityRisk, Dim2xShortProbeRisk, Dim2xFormatProtoAnomaly} {
		v[d] = 1
		if loneRecordSignal(&v, Dim2xSubCRLFHeaderSplit) {
			t.Fatalf("lost independent coordinate %d", d)
		}
		v[d] = 0
	}
}

package secvec

import (
	"encoding/binary"
	"errors"
	"math"
	"strings"
)

const wafEvidenceDim = WAFFieldStats + 2 + 15 + 2 + 4

type wafTextHeadJSON struct {
	Weights []byte  `json:"weights"`
	Scale   float64 `json:"scale"`
	Bias    float64 `json:"bias"`
}

type wafRecallJSON struct {
	General  wafTextHeadJSON `json:"general"`
	XSS      wafTextHeadJSON `json:"xss"`
	Evidence struct {
		Dimension int           `json:"dimension"`
		Intercept float64       `json:"intercept"`
		Trees     []wafTreeJSON `json:"trees"`
	} `json:"evidence"`
	Markup      [][]int   `json:"markup_keys"`
	Layouts     [][]int   `json:"layout_keys"`
	Layout      []float64 `json:"layout_margins"`
	Rescue      []float64 `json:"rescue_margins"`
	NativeFloor *float64  `json:"native_floor"`
}

type wafRecall struct {
	general, xss                 []int16
	gScale, xScale, gBias, xBias float64
	evidence                     WAFRequestModel
	markup                       [3][4096]bool
	layouts                      [2]map[int]bool
	layout, rescue               [2]float64
	nativeFloor                  float64
}

func compileWAFRecall(d *wafRecallJSON) (*wafRecall, error) {
	if d == nil || d.NativeFloor == nil || *d.NativeFloor <= 0 || *d.NativeFloor > 1 ||
		len(d.General.Weights) != 2*WAFTextBins || len(d.XSS.Weights) != 2*WAFTextBins ||
		d.General.Scale <= 0 || d.XSS.Scale <= 0 || d.Evidence.Dimension != wafEvidenceDim ||
		len(d.Markup) != 3 || len(d.Layouts) != 2 || len(d.Layout) != 2 || len(d.Rescue) != 2 {
		return nil, errors.New("secvec: invalid WAF recall profile")
	}
	trees, err := compileWAFTrees(d.Evidence.Trees, wafEvidenceDim)
	if err != nil {
		return nil, err
	}
	m := &wafRecall{gScale: d.General.Scale, xScale: d.XSS.Scale, gBias: d.General.Bias, xBias: d.XSS.Bias,
		nativeFloor: *d.NativeFloor, evidence: WAFRequestModel{trees: trees, bias: d.Evidence.Intercept}}
	unpack := func(raw []byte) []int16 {
		v := make([]int16, WAFTextBins)
		for i := range v {
			v[i] = int16(binary.LittleEndian.Uint16(raw[2*i:]))
		}
		return v
	}
	m.general, m.xss = unpack(d.General.Weights), unpack(d.XSS.Weights)
	copy(m.layout[:], d.Layout)
	copy(m.rescue[:], d.Rescue)
	for i, keys := range d.Markup {
		for _, k := range keys {
			if k <= 0 || k >= len(m.markup[i]) || m.markup[i][k] {
				return nil, errors.New("secvec: invalid WAF markup key")
			}
			m.markup[i][k] = true
		}
	}
	for i, keys := range d.Layouts {
		m.layouts[i] = make(map[int]bool, len(keys))
		for _, k := range keys {
			if k <= 0 || k >= 1<<21 || m.layouts[i][k] {
				return nil, errors.New("secvec: invalid WAF field layout key")
			}
			m.layouts[i][k] = true
		}
	}
	return m, nil
}

var wafMarkupIndices = [...]int{18, 20, 19, 22, 24, 25, 31, 32, 33, 34, 38, 39}
var wafLayoutIndices = [...]int{1, 2, 3, 4, 5, 6, 7, 9, 10, 13, 14, 18, 21, 23, 25, 26, 27, 29}

func wafPresenceKey(v []float32, indices []int) int {
	key := 0
	for bit, j := range indices {
		if v[j] > 0 {
			key |= 1 << bit
		}
	}
	return key
}
func wafLayoutKey(v []float32) int {
	if v[1]+v[2]+v[3]+v[7]+v[9]+v[10] == 0 {
		return 0
	}
	key := wafPresenceKey(v, wafLayoutIndices[:])
	if v[0] > .35 {
		key |= 1 << 18
	}
	if v[11] > .05 {
		key |= 1 << 19
	}
	if v[12] > .125 {
		key |= 1 << 20
	}
	return key
}

func wafFieldCues(v []float32) (strong, diverse, corroborated bool) {
	quote := v[2] > 0 && (v[9] > 0 || v[23] > 0 || v[25] > 0)
	control := v[3] > 0 && (v[6] > 0 || v[7] > 0 || v[23] > 0)
	count := 0
	for _, n := range v[1:11] {
		if n > 0 {
			count++
		}
	}
	strong, diverse = quote || control, count >= 2
	return strong, diverse, diverse && (strong || v[25] > 0 && v[21] > 0 || v[3] > 0 && v[23] > 0)
}

type wafRecallContext struct {
	shape                       [WAFFieldStats]float32
	markup, layout, conditional bool
}

// Only bytes visible to the bounded shape encoder can activate either lookup.
func hasWAFShapeInput[T ~string | ~[]byte](s T) bool {
	if len(s) > 2*wafTextWindow {
		return hasWAFShapeInput(s[:wafTextWindow]) || hasWAFShapeInput(s[len(s)-wafTextWindow:])
	}
	return strings.IndexByte(string(s), '%') >= 0 || strings.IndexByte(string(s), '<') >= 0 || strings.IndexByte(string(s), '&') >= 0
}

func (m *wafRecall) inspect(target string, body []byte) (r wafRecallContext) {
	if !hasWAFShapeInput(target) && !hasWAFShapeInput(body) {
		return r
	}
	r.shape = wafFieldStats(target, body)
	z := &r.shape
	context := 0
	if z[13] > 0 {
		context = 1
	}
	r.markup = m.markup[context][wafPresenceKey(z[:40], wafMarkupIndices[:])] || m.markup[2][wafPresenceKey(z[40:], wafMarkupIndices[:])]
	r.layout = m.layouts[0][wafLayoutKey(z[:40])] || m.layouts[1][wafLayoutKey(z[40:])]
	if r.markup || r.layout {
		return r
	}
	sa, da, ca := wafFieldCues(z[:40])
	sb, db, cb := wafFieldCues(z[40:])
	strict := (sa || sb) && (da || db)
	if strict {
		r.conditional = ca || cb
		return r
	}
	if z[23] > 0 && z[0] > 0 && z[9] > 0 && z[13] == 0 {
		for _, n := range z[1:9] {
			if n > 0 {
				r.conditional = true
				break
			}
		}
	}
	return r
}

// agrees evaluates the two fitted margins lazily. A native rejection can only
// change inside the recovery interval; other requests skip that text projection.
func (m *wafRecall) agrees(target string, body []byte, fast *[DimFastWAFRequest]float32, content *[DimWAFContent]float32, measured bool, z *[WAFFieldStats]float32, margins [2]float64) bool {
	var buf [4 * wafTextWindow]uint16
	ids := wafTextTerms(buf[:0], target, body)
	var g, x int32
	for _, k := range ids {
		g += int32(m.general[k])
		x += int32(m.xss[k])
	}
	norm := math.Sqrt(float64(max(1, len(ids))))
	general := float64(float32(float64(g)*m.gScale/norm + m.gBias))
	if general < margins[0] {
		return false
	}
	if !measured {
		*content = contentVector(target, body)
	}
	var v [wafEvidenceDim]float32
	copy(v[:], z[:])
	copy(v[80:82], content[14:16])
	copy(v[82:97], content[25:40])
	v[97] = float32(general)
	v[98] = float32(float64(x)*m.xScale/norm + m.xBias)
	copy(v[99:], fast[76:80])
	return m.evidence.logit(v[:]) >= margins[1]
}

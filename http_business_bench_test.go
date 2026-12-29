//go:build minirehs_regions

package secvec

import (
	"strconv"
	"testing"
)

var benchmarkBusinessMatch HTTPBusinessMatch

func BenchmarkHTTPBusinessClassify(b *testing.B) {
	o := businessExample(b, businessRequest(`{"metric":"visits","value":23,"event":"batch","timestamp":345}`))
	for _, n := range []int{1, 4, 10, 12, 64, 127, 256} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			m := &HTTPBusinessModel{centers: make([]businessCenter, n)}
			for j := range m.centers {
				m.centers[j] = businessCenter{label: strconv.Itoa(j), vector: o.vector, groups: 3, cohesion: 1}
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				benchmarkBusinessMatch = m.Classify(&o)
			}
		})
	}
}

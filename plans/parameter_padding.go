package plans

import "github.com/yaklang/minirehs/ragel"

// Padding is a spelling decision of the occurrence API. It never
// changes the physical assignment of the detector or its plus view.
func paddedComponent() *ragel.ColumnSuffix {
	p := &ragel.ColumnSuffix{MinWidth: 22, Multiple: 4, MaxTail: 2}
	for i, v := range []string{"abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "0123456789", "-_/+"} {
		var set [4]uint64
		for j := range len(v) {
			b := v[j]
			set[b>>6] |= 1 << (b & 63)
			p.Allow[b>>6] |= 1 << (b & 63)
		}
		if i < 3 {
			p.Require = append(p.Require, set)
		}
	}
	return p
}
func paddedOperands(s ragel.States) {
	left, right := FormName, FormValue
	s["form"] = []ragel.Edge{ragel.On("=", "form-pad", ragel.Delay()), ragel.On("&", "form", ragel.Flush()), ragel.Otherwise("", ragel.Take(left)), ragel.AtEnd(ragel.Flush())}
	end, open := ragel.EndHeld(left, right), ragel.LinkHeld(left, right)
	tail := []ragel.Edge{ragel.On("&", "form", end), ragel.AtEnd(end), ragel.Otherwise("form-value", open, ragel.Take(right))}
	s["form-pad2"] = tail
	s["form-pad"] = append([]ragel.Edge{ragel.On("=", "form-pad2", ragel.Delay())}, tail...)
}

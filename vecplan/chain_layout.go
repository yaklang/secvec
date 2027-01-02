//go:build minirehs_regions && secvec_training

package vecplan

import "github.com/yaklang/minirehs/ragel"

// ChainLayout declares the boundary classes used by the position vector.
// Zero is reserved for an absent neighbor.
func ChainLayout() *ragel.ChainLayoutPlan { return chainLayout }

var chainLayout = func() *ragel.ChainLayoutPlan {
	var classes [256]uint8
	for i := range classes {
		classes[i] = layoutRole(byte(i))
	}
	return ragel.CompileChainLayout(classes)
}()

func layoutRole(c byte) uint8 {
	switch {
	case isASCIIAlpha(c):
		return 1
	case c >= '0' && c <= '9':
		return 2
	case c >= 128:
		return 3
	}
	switch c {
	case ' ', '\n', '\r', '\t':
		return 4
	case ';', '|', '&', ',', ':', '/', '.', '-', '_':
		return 5
	case 39, '"', 96:
		return 6
	case '(', ')', '[', ']', '<', '>', '{', '}':
		return 7
	}
	return 8
}

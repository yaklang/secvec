package secvec

import "github.com/yaklang/minirehs/ragel"

func init() {
	ragel.SetBase64PriorityPrefix([3]byte{'e', 'y', 'J'})
	if err := ragel.SetPercentAliasTable([]ragel.PercentAlias{
		{Pair1: [2]byte{'b', 'g'}, Pair2: [2]byte{'q', 'f'}, Out: '/'},
		{Pair1: [2]byte{'c', '0'}, Pair2: [2]byte{'q', 'f'}, Out: '/'},
		{Pair1: [2]byte{'c', '0'}, Pair2: [2]byte{'9', 'v'}, Out: '/'},
		{Pair1: [2]byte{'c', '1'}, Pair2: [2]byte{'p', 'c'}, Out: '\\'},
	}); err != nil {
		panic(err)
	}
}

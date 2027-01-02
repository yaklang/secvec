//go:build minirehs_regions

package vecplan

import "github.com/yaklang/minirehs/ragel"

// A percent marker cannot occur within either suffix alphabet. Another
// trigger thus cannot invalidate a prefix that could still complete.
var transportEscapes = func() *ragel.FollowingPlan {
	p, err := ragel.CompileFollowing([]ragel.Following{
		{Trigger: "%25", Expression: "[[:xdigit:]]{2}", Bit: 0},
		{Trigger: "%u", FoldTrigger: true, Expression: "[[:xdigit:]]{4}", Bit: 0},
	}, 8)
	if err != nil {
		panic(err)
	}
	return p
}()

// TransportEscapes is the shared set of markers requiring a deeper view.
func TransportEscapes() *ragel.FollowingPlan { return transportEscapes }

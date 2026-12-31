package vecplan

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
	"sync"
)

const (
	RelativeNavigation uint64 = 1 << iota
	OwnedNavigation
)

// NavigationColumns binds both authorities and the source range of the
// target while consuming a complete, single-argument navigation record.
// Encoded separators here are part of the argument, never field boundaries.
func NavigationColumns() *ragel.ColumnForms { return navigationColumns() }

var navigationColumns = sync.OnceValue(func() *ragel.ColumnForms {
	const scheme = `(?i:https?://)`
	const name = `(` + webLabel + `[.])+[a-zA-Z]{2,}`
	const route = `(?i:/([a-z0-9_.-]+/)*(go|redirect|continue|forward|out|jump)[?](to|next|destination|url|return|return_to|redirect|redirect_uri|goto)=)`
	const owner = scheme + name
	const head = `(` + owner + `)?` + route
	const slash = `%2[fF]`
	const port = `(%3[aA]([1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5]))?`
	const target = slash + slash + name + port + `(` + slash + `[a-zA-Z0-9_.~-]*)*`
	f := fieldplan.CompileWireForms
	host := f(name)
	p, err := ragel.CompileColumnForms(ragel.ColumnFormsSpec{
		Limit: 4096, Forms: []string{route + target, owner + route + target},
		Spans: []ragel.ColumnSpanSpec{
			{Head: f(scheme), Value: host},
			{Head: f(head + slash + slash), Value: host},
			{Head: f(head), Value: f(target)},
		},
		Hosts: &ragel.HostColumns{Plan: DestinationHost(), Spans: []int{0, 1}},
	})
	if err != nil {
		panic(err)
	}
	return p
})

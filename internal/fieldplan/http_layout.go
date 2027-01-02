package fieldplan

import "github.com/yaklang/minirehs/ragel"

// These positions refer to a complete field of at most eight bytes.
// The same class table serves the original and derived spelling.
const (
	LayoutZero = iota
	LayoutSpace
	LayoutControl
	LayoutPrint
	LayoutText
	LayoutPunct
	LayoutLine
	LayoutAssignment
)

var rpcLayout = func() *ragel.ShortLayoutPlan {
	var groups [8][4]uint64
	for i := 0; i < 256; i++ {
		at := uint(i)
		add := func(j int) { groups[j][at>>6] |= 1 << (at & 63) }
		if i < 32 {
			add(LayoutControl)
		}
		if i >= 32 && i < 127 {
			add(LayoutPrint)
			if i < '0' || i > '9' {
				add(LayoutText)
			}
		}
	}
	groups[LayoutZero] = ragel.BuildByteSetMask("\x00")
	groups[LayoutSpace] = ragel.BuildByteSetMask(" ")
	groups[LayoutPunct] = ragel.BuildByteSetMask("<>$;|\x60'\"%/\\{}()")
	groups[LayoutLine] = ragel.BuildByteSetMask("\r\n")
	groups[LayoutAssignment] = ragel.BuildByteSetMask("=")
	return ragel.CompileShortLayout(groups, true)
}()

func ShortLayout() *ragel.ShortLayoutPlan { return rpcLayout }

// Distinguish actual percent octets from literal template delimiters at
// the same origin. The exceptions are local to the candidate occurrence.
var wireEscape = func() *ragel.ContextPlan {
	cell := func(at int, set string) ragel.RelativeClass {
		return ragel.RelativeClass{Offset: at, Mask: ragel.BuildByteSetMask(set)}
	}
	end := func(at int) ragel.RelativeClass {
		x := cell(at, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
		for j := range x.Mask {
			x.Mask[j] = ^x.Mask[j]
		}
		x.Edge = true
		return x
	}
	const hex = "0123456789abcdef"
	q := ragel.LiteralContext{FoldASCII: true}
	for i := range 256 {
		if i != '%' {
			q.Triggers = append(q.Triggers, string([]byte{'%', hex[i>>4], hex[i&15]}))
		}
	}
	for _, left := range [][]ragel.RelativeClass{{cell(-1, "<")}, {cell(-2, "<"), cell(-1, "/")}} {
		q.Except = append(q.Except,
			append(left, cell(1, "Dd"), cell(2, "Ee"), cell(3, "Ff"), end(4)),
			append(left, cell(1, "Cc"), cell(2, "Aa"), cell(3, "Ll"), cell(4, "Ll"), end(5)))
	}
	p, err := ragel.CompileLiteralContext(q)
	if err != nil {
		panic(err)
	}
	return p
}()

func WireEscape() *ragel.ContextPlan { return wireEscape }

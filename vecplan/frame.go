package vecplan

import "github.com/yaklang/minirehs/ragel"

const (
	className = 1 << iota
	qualifiedName
	untrustedName
	recordNil
	recordString
	recordValue
	recordObject
	recordParent
	recordCustom
)

// objectLayout is selected by the stream signature. Length-delimited
// names and field descriptors use the same byte cursor as the lexer.
// A name appearing in an opaque string is not a field descriptor.
func objectLayout() *ragel.BinaryFrame {
	const name = "[a-zA-Z0-9_$.\\[;/]"
	classes, err := ragel.CompileASCIIClassifier([]string{
		name + "+",
		"[a-zA-Z0-9_$.;/]" + name + "*[./]" + name + "*",
		"(?i:java[.](?:util[.]PriorityQueue|lang[.](?:Class|Thread|System))|(?:sun|com[.]sun|jdk|javax[.](?:management|naming|script|xml[.]transform)|java[.](?:rmi|security|lang[.](?:reflect|invoke))|org[.]apache[.]shiro[.]crypto|org[.]springframework[.](?:aop|beans|context|expression)|weblogic|jboss|org[.]jboss|bsh|ognl|freemarker|org[.]apache[.]velocity)[.].*|org[.]apache[.]shiro[.]auth.*)",
	}, 768)
	if err != nil {
		panic(err)
	}
	var normal, custom []byte
	for b := byte(1); b <= 31; b++ {
		if b&6 == 6 {
			continue
		}
		if b&5 != 0 {
			custom = append(custom, b)
		} else {
			normal = append(normal, b)
		}
	}
	selectOn := func(edges ...ragel.FrameChoice) ragel.FrameNode {
		return ragel.FrameNode{Op: ragel.FrameSelect, Choices: edges}
	}
	edge := func(chars string, next uint8, mark uint64) ragel.FrameChoice {
		return ragel.FrameChoice{Bytes: chars, Next: next, Emit: mark}
	}
	const (
		kind = 1 + iota
		text
		desc
		typ
		serial
		attrs
		count
		field
		primitive
		object
		reference
		short
		handle
		long
		ann
		block
		note
		parent
	)
	member := func(op ragel.FrameOp, width, min int) ragel.FrameNode {
		return ragel.FrameNode{Op: op, Width: width, Min: min, Next: field, Advance: true, Empty: ann}
	}
	return &ragel.BinaryFrame{Prefix: binaryLayout, Nodes: []ragel.FrameNode{
		selectOn(edge("p", 0, recordNil), edge("t", text, recordString), edge("s", desc, recordObject), edge("uv~", desc, recordValue)),
		{Op: ragel.FrameBlob, Width: 2},
		selectOn(edge("r", typ, 0)),
		{Op: ragel.FrameBlob, Width: 2, Min: 3, Whole: classes, Next: serial},
		{Op: ragel.FrameSkip, Width: 8, Next: attrs},
		selectOn(edge(string(normal), count, 0), edge(string(custom), count, recordCustom)),
		{Op: ragel.FrameCount, Width: 2, Max: 256, Next: field, Empty: ann},
		selectOn(edge("BCDFIJSZ", primitive, 0), edge("L[", object, 0)),
		member(ragel.FrameBlob, 2, 1),
		{Op: ragel.FrameBlob, Width: 2, Min: 1, Next: reference},
		selectOn(edge("t", short, 0), edge("q", handle, 0), edge("|", long, 0)),
		member(ragel.FrameBlob, 2, 0),
		member(ragel.FrameSkip, 4, 0),
		member(ragel.FrameBlob, 8, 0),
		selectOn(edge("w", block, 0), edge("t", note, 0), edge("x", parent, 0)),
		{Op: ragel.FrameBlob, Width: 1, Next: ann},
		{Op: ragel.FrameBlob, Width: 2, Next: ann},
		selectOn(edge("p", 0, recordParent), edge("qr", 0, 0)),
	}}
}

func completeObject(f ragel.BinaryFacts) bool {
	l := f.Layout
	if f.Bytes < 6 || !l.Started || l.Status != 0 || l.End == 0 {
		return false
	}
	m := l.Classes
	if m&(recordNil|recordString) != 0 {
		return true
	}
	if m&className == 0 || m&untrustedName != 0 || m&recordObject != 0 && m&qualifiedName == 0 {
		return false
	}
	return m&(recordParent|recordCustom) != recordParent|recordCustom || l.End == f.Bytes
}

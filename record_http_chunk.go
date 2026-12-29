package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

const (
	recordZeroEnd = iota
	recordBareZero
	recordDoubleZero
)

var recordChunks = func() *ragel.RecordChunkPlan {
	p, err := ragel.CompileChunkPlan(ragel.ChunkSpec{Syntax: plans.ChunkSyntax(), Trailers: recordHeaders, MaxTrailers: 48})
	if err != nil {
		panic(err)
	}
	m, err := ragel.CompileLiteralMask([]ragel.LiteralBit{
		{Bit: recordZeroEnd, Text: "0\r\n\r\n"},
		{Bit: recordBareZero, Text: "\n0\n"},
		{Bit: recordDoubleZero, Text: "\n00\r\n"},
		{Bit: recordDoubleZero, Text: "\n00\n"},
	})
	if err != nil {
		panic(err)
	}
	q, err := ragel.CompileRecordChunkPlan(ragel.RecordChunkSpec{Chunks: p, Marks: m, MaxLines: 48, MaxDigits: 4})
	if err != nil {
		panic(err)
	}
	return q
}()

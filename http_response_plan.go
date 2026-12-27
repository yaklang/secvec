package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/httpplan"
)

const (
	responseJSONClass ragel.Class = 1 << iota
	responseHTMLClass
)

const (
	responseSampleBytes = 4096
	responseHeadBytes   = 256
	responseKeyBudget   = 16
)

// Media and body prefixes contribute independent observations. HTML
// takes precedence at projection time, including a late program match.
var responseTextPlan = func() *ragel.ResponsePlan {
	p, err := ragel.CompileResponsePlan(ragel.ResponseSpec{
		SampleBytes: responseSampleBytes, CommaWindow: 16, MinCommas: 2, MinColons: 5, CommaExclude: "{}",
		Prefixes: []ragel.Word{
			{ID: 1, Text: "{", Match: ragel.WordPrefix, Class: responseJSONClass},
			{ID: 2, Text: "[", Match: ragel.WordPrefix, Class: responseJSONClass},
			{ID: 3, Text: "<!doctype html", Match: ragel.WordPrefix, FoldASCII: true, Class: responseHTMLClass},
			{ID: 4, Text: "<html", Match: ragel.WordPrefix, FoldASCII: true, Class: responseHTMLClass},
		},
		Strings: jsonText, MaxKeyBytes: 32, KeyPrefix: "RK:",
		KeysIf: responseJSONClass, KeysUnless: responseHTMLClass,
	})
	if err != nil {
		panic(err)
	}
	return p
}()

func responseClasses(media entityProjection) ragel.Class {
	if media.active(httpplan.EntityHTML) {
		return responseHTMLClass
	}
	if media.active(httpplan.EntityJSON) {
		return responseJSONClass
	}
	return 0
}

func (s *httpScanScratch) scanResponse(program *ragel.Program, body []byte, declared ragel.Class, keys []ragel.ResponseKey, stats *HTTPScanStats) ragel.ResponseFacts {
	if s.program != program {
		sc, err := program.NewScratch()
		if err != nil {
			panic(err)
		}
		s.program, s.scratch = program, sc
	}
	v, err := responseTextPlan.Scan(body, declared, keys, program, s.scratch)
	if err != nil {
		panic(err)
	}
	// Empty or padding-only samples do not contribute a protocol region.
	if v.TrimStart < v.TrimEnd {
		stats.ProtocolCalls++
		stats.ProtocolRegions++
		stats.ProtocolBytes += v.End - v.Start
	}
	return v
}

package plans

import (
	"github.com/yaklang/minirehs/ragel"
)

const (
	ResponseJSONClass ragel.Class = 1 << iota
	ResponseHTMLClass
)

const (
	responseSampleBytes = 4096
	ResponseHeadBytes   = 256
	ResponseKeyBudget   = 16
)

// Media and body prefixes contribute independent observations. HTML
// takes precedence at projection time, including a late program match.
func CompileResponseText(jsonText *ragel.JSONStringPlan) *ragel.ResponsePlan {
	p, err := ragel.CompileResponsePlan(ragel.ResponseSpec{
		SampleBytes: responseSampleBytes, CommaWindow: 16, MinCommas: 2, MinColons: 5, CommaExclude: "{}",
		Prefixes: []ragel.Word{
			{ID: 1, Text: "{", Match: ragel.WordPrefix, Class: ResponseJSONClass},
			{ID: 2, Text: "[", Match: ragel.WordPrefix, Class: ResponseJSONClass},
			{ID: 3, Text: "<!doctype html", Match: ragel.WordPrefix, FoldASCII: true, Class: ResponseHTMLClass},
			{ID: 4, Text: "<html", Match: ragel.WordPrefix, FoldASCII: true, Class: ResponseHTMLClass},
		},
		Strings: jsonText, MaxKeyBytes: 32, KeyPrefix: "RK:",
		KeysIf: ResponseJSONClass, KeysUnless: ResponseHTMLClass,
	})
	if err != nil {
		panic(err)
	}
	return p
}

// ResponseClasses resolves the committed media facts before text scanning.
func (media BodyFacts) ResponseClasses() ragel.Class {
	if yes, known := media.Get(EntityHTML); known && yes {
		return ResponseHTMLClass
	}
	if yes, known := media.Get(EntityJSON); known && yes {
		return ResponseJSONClass
	}
	return 0
}

package triage

import (
	"fmt"
	"math"
	"strings"

	"github.com/yaklang/minirehs/morpheme"
)

func formatAtomRibbon(atoms []morpheme.Atom, raw []byte, maxAtoms int) string {
	if len(atoms) == 0 {
		return "(empty)"
	}
	var b strings.Builder
	limit := minInt(len(atoms), maxAtoms)
	for i := 0; i < limit; i++ {
		if i > 0 {
			b.WriteString(" -> ")
		}
		a := atoms[i]
		ex := safeExcerpt(raw, int(a.RawStart), int(a.RawEnd), 16)
		fmt.Fprintf(&b, "%s(%q)", shortAtomKindName(a.Kind), ex)
	}
	if len(atoms) > limit {
		fmt.Fprintf(&b, " ...(+%d)", len(atoms)-limit)
	}
	return b.String()
}

func shortAtomKindName(k morpheme.AtomKind) string {
	switch k {
	case morpheme.AtomInteger, morpheme.AtomDecimal, morpheme.AtomHexNumberCandidate, morpheme.AtomScientificNumberCandidate:
		return "NUM"
	case morpheme.AtomKeywordCandidate:
		return "KW"
	case morpheme.AtomIdentifier, morpheme.AtomMixedIdentifier:
		return "ID"
	case morpheme.AtomWord:
		return "WORD"
	case morpheme.AtomQuote:
		return "QUOTE"
	case morpheme.AtomStringLiteralCandidate, morpheme.AtomQuotedSpan:
		return "STR"
	case morpheme.AtomComparisonOp:
		return "CMP"
	case morpheme.AtomArithmeticOp:
		return "ARITH"
	case morpheme.AtomLogicalOp:
		return "LOGIC"
	case morpheme.AtomAssignmentOp:
		return "ASSIGN"
	case morpheme.AtomBracketOpen:
		return "OPEN"
	case morpheme.AtomBracketClose:
		return "CLOSE"
	case morpheme.AtomTagOpenCandidate:
		return "TAG<"
	case morpheme.AtomTagCloseCandidate:
		return ">TAG"
	case morpheme.AtomStatementBoundary:
		return "STMT_SEP"
	default:
		return atomKindName(k)
	}
}

func cosineSimSlice(a, b []float32) float64 {
	var dot, na, nb float64
	n := minInt(len(a), len(b))
	for i := 0; i < n; i++ {
		va, vb := float64(a[i]), float64(b[i])
		dot += va * vb
		na += va * va
		nb += vb * vb
	}
	if na == 0 && nb == 0 {
		return 1.0
	}
	if na == 0 || nb == 0 {
		return 0.0
	}
	return dot / (math.Sqrt(na) * math.Sqrt(nb))
}

func safeExcerpt(raw []byte, start, end, maxLen int) string {
	if start < 0 {
		start = 0
	}
	if end > len(raw) {
		end = len(raw)
	}
	if start >= end || start >= len(raw) {
		return ""
	}
	s := string(raw[start:end])
	s = strings.ReplaceAll(s, "\r", `\r`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	s = strings.ReplaceAll(s, "\t", `\t`)
	if len(s) > maxLen {
		return s[:maxLen] + "..."
	}
	return s
}

func truncateStr(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

func nonEmpty(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func round4(x float64) float64 {
	if math.IsNaN(x) || math.IsInf(x, 0) {
		return 0
	}
	return math.Round(x*10000.0) / 10000.0
}

func atomKindName(k morpheme.AtomKind) string {
	names := [...]string{
		morpheme.AtomNone:                      "None",
		morpheme.AtomInteger:                   "Integer",
		morpheme.AtomDecimal:                   "Decimal",
		morpheme.AtomSignedNumberCandidate:     "SignedNumber",
		morpheme.AtomHexNumberCandidate:        "HexNumber",
		morpheme.AtomScientificNumberCandidate: "ScientificNumber",
		morpheme.AtomNumberSequence:            "NumberSequence",
		morpheme.AtomNumericPrefix:             "NumericPrefix",
		morpheme.AtomNumericSuffix:             "NumericSuffix",
		morpheme.AtomNumericOverflow:           "NumericOverflow",
		morpheme.AtomNonCanonicalNumber:        "NonCanonicalNumber",
		morpheme.AtomIdentifier:                "Identifier",
		morpheme.AtomWord:                      "Word",
		morpheme.AtomKeywordCandidate:          "KeywordCandidate",
		morpheme.AtomPropertyNameCandidate:     "PropertyName",
		morpheme.AtomVariableCandidate:         "Variable",
		morpheme.AtomTypeNameCandidate:         "TypeName",
		morpheme.AtomFunctionNameCandidate:     "FunctionName",
		morpheme.AtomNamespaceCandidate:        "Namespace",
		morpheme.AtomMixedIdentifier:           "MixedIdentifier",
		morpheme.AtomArithmeticOp:              "ArithmeticOp",
		morpheme.AtomComparisonOp:              "ComparisonOp",
		morpheme.AtomAssignmentOp:              "AssignmentOp",
		morpheme.AtomLogicalOp:                 "LogicalOp",
		morpheme.AtomBitwiseOpCandidate:        "BitwiseOp",
		morpheme.AtomMemberAccessOp:            "MemberAccessOp",
		morpheme.AtomSeparator:                 "Separator",
		morpheme.AtomDelimiter:                 "Delimiter",
		morpheme.AtomPrefixOp:                  "PrefixOp",
		morpheme.AtomSuffixOp:                  "SuffixOp",
		morpheme.AtomQuote:                     "Quote",
		morpheme.AtomEscape:                    "Escape",
		morpheme.AtomBracketOpen:               "BracketOpen",
		morpheme.AtomBracketClose:              "BracketClose",
		morpheme.AtomTagOpenCandidate:          "TagOpen",
		morpheme.AtomTagCloseCandidate:         "TagClose",
		morpheme.AtomColon:                     "Colon",
		morpheme.AtomComma:                     "Comma",
		morpheme.AtomStatementBoundary:         "StatementBoundary",
		morpheme.AtomCommentBoundary:           "CommentBoundary",
		morpheme.AtomPlainText:                 "PlainText",
		morpheme.AtomStringLiteralCandidate:    "StringLiteral",
		morpheme.AtomQuotedSpan:                "QuotedSpan",
		morpheme.AtomEscapeSequence:            "EscapeSequence",
		morpheme.AtomEntityReferenceCandidate:  "EntityRef",
		morpheme.AtomEncodedSpanCandidate:      "EncodedSpan",
		morpheme.AtomUnicodeCharClass:          "UnicodeClass",
		morpheme.AtomControlCharacter:          "ControlChar",
		morpheme.AtomBinarySpan:                "BinarySpan",
		morpheme.AtomInvalidEncoding:           "InvalidEncoding",
		morpheme.AtomLineBreak:                 "LineBreak",
		morpheme.AtomWhitespaceRun:             "WhitespaceRun",
		morpheme.AtomMixedScript:               "MixedScript",
	}
	if int(k) < len(names) && names[k] != "" {
		return names[k]
	}
	return fmt.Sprintf("Atom(%d)", k)
}

func atomFamilyName(f morpheme.AtomFamily) string {
	switch f {
	case morpheme.FamilyNumeric:
		return "Numeric"
	case morpheme.FamilyIdentifier:
		return "Identifier"
	case morpheme.FamilyOperator:
		return "Operator"
	case morpheme.FamilyDelimiter:
		return "Delimiter"
	case morpheme.FamilyQuoteString:
		return "QuoteString"
	case morpheme.FamilyTagMarkup:
		return "TagMarkup"
	case morpheme.FamilyTextEncoding:
		return "TextEncoding"
	case morpheme.FamilyControlInvalid:
		return "ControlInvalid"
	default:
		return "None"
	}
}

func boundaryStrengthName(s morpheme.BoundaryStrength) string {
	switch s {
	case morpheme.StrengthPhysicalChunk:
		return "PhysicalChunk"
	case morpheme.StrengthLexical:
		return "Lexical"
	case morpheme.StrengthSemantic:
		return "Semantic"
	case morpheme.StrengthStructural:
		return "Structural"
	case morpheme.StrengthTransport:
		return "Transport"
	default:
		return fmt.Sprintf("Strength(%d)", s)
	}
}

func boundaryKindNames(m morpheme.BoundaryMask) []string {
	table := []struct {
		bit  morpheme.BoundaryMask
		name string
	}{
		{morpheme.BoundWhitespace, "Whitespace"},
		{morpheme.BoundWhitespaceRun, "WhitespaceRun"},
		{morpheme.BoundLineBreak, "LineBreak"},
		{morpheme.BoundCommentCandidate, "Comment"},
		{morpheme.BoundString, "String"},
		{morpheme.BoundQuote, "Quote"},
		{morpheme.BoundIntraWord, "IntraWord"},
		{morpheme.BoundNumIdent, "NumIdentZeroGap"},
		{morpheme.BoundOperator, "Operator"},
		{morpheme.BoundBracket, "Bracket"},
		{morpheme.BoundTag, "Tag"},
		{morpheme.BoundControlChar, "ControlOrZWSP"},
		{morpheme.BoundUnicodeSeparator, "UnicodeSep"},
		{morpheme.BoundEncodingEscape, "EncodingEscape"},
		{morpheme.BoundDecodeLayerDelta, "DecodeLayerDelta"},
		{morpheme.BoundTypeChange, "TypeChange"},
		{morpheme.BoundParameter, "Parameter"},
		{morpheme.BoundHTTPField, "HTTPField"},
		{morpheme.BoundJSONContainer, "JSONContainer"},
		{morpheme.BoundDocRegion, "DocFenceRegion"},
		{morpheme.BoundEOF, "EOF"},
		{morpheme.BoundTruncation, "Truncation"},
		{morpheme.BoundUnparseable, "Unparseable"},
	}
	var out []string
	for _, it := range table {
		if m&it.bit != 0 {
			out = append(out, it.name)
		}
	}
	return out
}

func compositeKindName(k morpheme.CompositeKind) string {
	names := [...]string{
		morpheme.CompNone:               "None",
		morpheme.CompNumericComparison:  "NumericComparison",
		morpheme.CompBinaryComparison:   "BinaryComparison",
		morpheme.CompArithmeticExpr:     "ArithmeticExpr",
		morpheme.CompAssignmentExpr:     "AssignmentExpr",
		morpheme.CompFunctionCall:       "FunctionCall",
		morpheme.CompGroupExpr:          "GroupExpr",
		morpheme.CompMemberAccess:       "MemberAccess",
		morpheme.CompLogicalExpr:        "LogicalExpr",
		morpheme.CompPredicateFragment:  "PredicateFragment",
		morpheme.CompKeyValuePair:       "KeyValuePair",
		morpheme.CompElementStart:       "ElementStart",
		morpheme.CompClosedElement:      "ClosedElement",
		morpheme.CompPipelineChain:      "PipelineChain",
		morpheme.CompSubshellOrTemplate: "SubshellOrTemplate",
		morpheme.CompPathSequence:       "PathSequence",
	}
	if int(k) < len(names) && names[k] != "" {
		return names[k]
	}
	return fmt.Sprintf("Comp(%d)", k)
}

func fragmentKindName(k morpheme.FragmentKind) string {
	names := [...]string{
		morpheme.FragNone:                     "None",
		morpheme.FragCompleteExpression:       "CompleteExpression",
		morpheme.FragPartialExpression:        "PartialExpression",
		morpheme.FragOpenExpression:           "OpenExpression",
		morpheme.FragClosedExpression:         "ClosedExpression",
		morpheme.FragLeftOpenFragment:         "LeftOpenFragment",
		morpheme.FragRightOpenFragment:        "RightOpenFragment",
		morpheme.FragMissingOperand:           "MissingOperand",
		morpheme.FragMissingOperator:          "MissingOperator",
		morpheme.FragMissingTerminator:        "MissingTerminator",
		morpheme.FragUnmatchedDelimiter:       "UnmatchedDelimiter",
		morpheme.FragIncompleteCall:           "IncompleteCall",
		morpheme.FragIncompleteStatement:      "IncompleteStatement",
		morpheme.FragIsolatedPredicate:        "IsolatedPredicate",
		morpheme.FragDetachedAttribute:        "DetachedAttribute",
		morpheme.FragDetachedValue:            "DetachedValue",
		morpheme.FragEmbeddedLanguageFragment: "EmbeddedLanguageFragment",
		morpheme.FragAmbiguousFragment:        "AmbiguousFragment",
	}
	if int(k) < len(names) && names[k] != "" {
		return names[k]
	}
	return fmt.Sprintf("Frag(%d)", k)
}

func fragmentMaskNames(m morpheme.FragmentMask) []string {
	var out []string
	for k := morpheme.FragmentKind(1); k < morpheme.NumFragmentKinds; k++ {
		if m&(1<<uint(k)) != 0 {
			out = append(out, fragmentKindName(k))
		}
	}
	return out
}

func truthName(t morpheme.EvalTruth) string {
	switch t {
	case morpheme.TruthConstantTrue:
		return "ConstantTrue"
	case morpheme.TruthConstantFalse:
		return "ConstantFalse"
	case morpheme.TruthNull:
		return "Null"
	case morpheme.TruthInvalid:
		return "Invalid"
	case morpheme.TruthOverflow:
		return "Overflow"
	default:
		return "Unknown"
	}
}

func valRelName(r morpheme.ValueRelation) string {
	switch r {
	case morpheme.ValRelEqual:
		return "Equal"
	case morpheme.ValRelNotEqual:
		return "NotEqual"
	case morpheme.ValRelLess:
		return "Less"
	case morpheme.ValRelGreater:
		return "Greater"
	case morpheme.ValRelComparable:
		return "Comparable"
	case morpheme.ValRelNonComparable:
		return "NonComparable"
	case morpheme.ValRelNullOperand:
		return "NullOperand"
	case morpheme.ValRelDialectCoercion:
		return "DialectCoercion"
	default:
		return "Unknown"
	}
}

func languageName(id morpheme.LanguageID) string {
	names := [...]string{
		morpheme.LangSQL:        "SQL",
		morpheme.LangJavaScript: "JavaScript",
		morpheme.LangHTML:       "HTML",
		morpheme.LangShell:      "Shell",
		morpheme.LangJSON:       "JSON",
		morpheme.LangXML:        "XML",
		morpheme.LangTemplate:   "Template",
		morpheme.LangURLParams:  "URLParams",
		morpheme.LangLDAP:       "LDAP",
		morpheme.LangConfig:     "Config",
		morpheme.LangProseDoc:   "ProseDoc",
	}
	if int(id) < len(names) && names[id] != "" {
		return names[id]
	}
	return fmt.Sprintf("Lang(%d)", id)
}

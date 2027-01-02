// Package morpheme preserves the original SecVec public API. The streaming
// kernel, grammar state and reducers live in github.com/yaklang/minirehs/morpheme.
// Type aliases keep methods and state identical across the two import paths.
package morpheme

import core "github.com/yaklang/minirehs/morpheme"

type (
	StatementCall = core.StatementCall
)

type (
	AtomKind     = core.AtomKind
	AtomFamily   = core.AtomFamily
	RoleMask     = core.RoleMask
	AtomFlags    = core.AtomFlags
	ScriptMask   = core.ScriptMask
	OperatorCode = core.OperatorCode
	Atom         = core.Atom
)

const (
	AtomNone                      = core.AtomNone
	AtomInteger                   = core.AtomInteger
	AtomDecimal                   = core.AtomDecimal
	AtomSignedNumberCandidate     = core.AtomSignedNumberCandidate
	AtomHexNumberCandidate        = core.AtomHexNumberCandidate
	AtomScientificNumberCandidate = core.AtomScientificNumberCandidate
	AtomNumberSequence            = core.AtomNumberSequence
	AtomNumericPrefix             = core.AtomNumericPrefix
	AtomNumericSuffix             = core.AtomNumericSuffix
	AtomNumericOverflow           = core.AtomNumericOverflow
	AtomNonCanonicalNumber        = core.AtomNonCanonicalNumber
	AtomIdentifier                = core.AtomIdentifier
	AtomWord                      = core.AtomWord
	AtomKeywordCandidate          = core.AtomKeywordCandidate
	AtomPropertyNameCandidate     = core.AtomPropertyNameCandidate
	AtomVariableCandidate         = core.AtomVariableCandidate
	AtomTypeNameCandidate         = core.AtomTypeNameCandidate
	AtomFunctionNameCandidate     = core.AtomFunctionNameCandidate
	AtomNamespaceCandidate        = core.AtomNamespaceCandidate
	AtomMixedIdentifier           = core.AtomMixedIdentifier
	AtomArithmeticOp              = core.AtomArithmeticOp
	AtomComparisonOp              = core.AtomComparisonOp
	AtomAssignmentOp              = core.AtomAssignmentOp
	AtomLogicalOp                 = core.AtomLogicalOp
	AtomBitwiseOpCandidate        = core.AtomBitwiseOpCandidate
	AtomMemberAccessOp            = core.AtomMemberAccessOp
	AtomSeparator                 = core.AtomSeparator
	AtomDelimiter                 = core.AtomDelimiter
	AtomPrefixOp                  = core.AtomPrefixOp
	AtomSuffixOp                  = core.AtomSuffixOp
	AtomQuote                     = core.AtomQuote
	AtomEscape                    = core.AtomEscape
	AtomBracketOpen               = core.AtomBracketOpen
	AtomBracketClose              = core.AtomBracketClose
	AtomTagOpenCandidate          = core.AtomTagOpenCandidate
	AtomTagCloseCandidate         = core.AtomTagCloseCandidate
	AtomColon                     = core.AtomColon
	AtomComma                     = core.AtomComma
	AtomStatementBoundary         = core.AtomStatementBoundary
	AtomCommentBoundary           = core.AtomCommentBoundary
	AtomPlainText                 = core.AtomPlainText
	AtomStringLiteralCandidate    = core.AtomStringLiteralCandidate
	AtomQuotedSpan                = core.AtomQuotedSpan
	AtomEscapeSequence            = core.AtomEscapeSequence
	AtomEntityReferenceCandidate  = core.AtomEntityReferenceCandidate
	AtomEncodedSpanCandidate      = core.AtomEncodedSpanCandidate
	AtomUnicodeCharClass          = core.AtomUnicodeCharClass
	AtomControlCharacter          = core.AtomControlCharacter
	AtomBinarySpan                = core.AtomBinarySpan
	AtomInvalidEncoding           = core.AtomInvalidEncoding
	AtomLineBreak                 = core.AtomLineBreak
	AtomWhitespaceRun             = core.AtomWhitespaceRun
	AtomMixedScript               = core.AtomMixedScript
	NumAtomKinds                  = core.NumAtomKinds
	FamilyNone                    = core.FamilyNone
	FamilyNumeric                 = core.FamilyNumeric
	FamilyIdentifier              = core.FamilyIdentifier
	FamilyOperator                = core.FamilyOperator
	FamilyDelimiter               = core.FamilyDelimiter
	FamilyQuoteString             = core.FamilyQuoteString
	FamilyTagMarkup               = core.FamilyTagMarkup
	FamilyTextEncoding            = core.FamilyTextEncoding
	FamilyControlInvalid          = core.FamilyControlInvalid
	NumAtomFamilies               = core.NumAtomFamilies
	RoleNone                      = core.RoleNone
	RoleNumericValue              = core.RoleNumericValue
	RoleIdentifier                = core.RoleIdentifier
	RoleNaturalWord               = core.RoleNaturalWord
	RoleKeyword                   = core.RoleKeyword
	RoleStringLiteral             = core.RoleStringLiteral
	RoleArithOp                   = core.RoleArithOp
	RoleCmpOp                     = core.RoleCmpOp
	RoleAssignOp                  = core.RoleAssignOp
	RoleLogicalOp                 = core.RoleLogicalOp
	RoleBitwiseOp                 = core.RoleBitwiseOp
	RoleMemberAccess              = core.RoleMemberAccess
	RoleSeparator                 = core.RoleSeparator
	RoleDelimiter                 = core.RoleDelimiter
	RolePrefixOp                  = core.RolePrefixOp
	RoleSuffixOp                  = core.RoleSuffixOp
	RoleQuoteSingle               = core.RoleQuoteSingle
	RoleQuoteDouble               = core.RoleQuoteDouble
	RoleQuoteBacktick             = core.RoleQuoteBacktick
	RoleEscape                    = core.RoleEscape
	RoleParenOpen                 = core.RoleParenOpen
	RoleParenClose                = core.RoleParenClose
	RoleBraceOpen                 = core.RoleBraceOpen
	RoleBraceClose                = core.RoleBraceClose
	RoleSquareOpen                = core.RoleSquareOpen
	RoleSquareClose               = core.RoleSquareClose
	RoleTagOpen                   = core.RoleTagOpen
	RoleTagClose                  = core.RoleTagClose
	RoleColon                     = core.RoleColon
	RoleComma                     = core.RoleComma
	RoleStmtBoundary              = core.RoleStmtBoundary
	RoleCommentBoundary           = core.RoleCommentBoundary
	RolePipeOrAlternation         = core.RolePipeOrAlternation
	RolePathSlash                 = core.RolePathSlash
	RoleIdentJoiner               = core.RoleIdentJoiner
	RoleRedirectOp                = core.RoleRedirectOp
	RoleVarSigil                  = core.RoleVarSigil
	RoleTemplateDelim             = core.RoleTemplateDelim
	RoleWildcard                  = core.RoleWildcard
	RoleNullLiteral               = core.RoleNullLiteral
	RoleBoolLiteral               = core.RoleBoolLiteral
	RoleCallableCand              = core.RoleCallableCand
	RolePropertyCand              = core.RolePropertyCand
	RoleNamespaceCand             = core.RoleNamespaceCand
	RoleControlOrZeroW            = core.RoleControlOrZeroW
	RoleRegexMeta                 = core.RoleRegexMeta
	RoleSetConnector              = core.RoleSetConnector
	RoleProjection                = core.RoleProjection
	RoleSourceClause              = core.RoleSourceClause
	RoleFilterClause              = core.RoleFilterClause
	RoleDollarSigil               = core.RoleDollarSigil
	RoleChoice                    = core.RoleChoice
	RoleGuard                     = core.RoleGuard
	RoleConsequent                = core.RoleConsequent
	RoleAlternative               = core.RoleAlternative
	RoleEnd                       = core.RoleEnd
	AtomFlagComplete              = core.AtomFlagComplete
	AtomFlagMappingExact          = core.AtomFlagMappingExact
	AtomFlagFromDecoded           = core.AtomFlagFromDecoded
	AtomFlagSignedPos             = core.AtomFlagSignedPos
	AtomFlagSignedNeg             = core.AtomFlagSignedNeg
	AtomFlagLeadingZero           = core.AtomFlagLeadingZero
	AtomFlagFiniteExact           = core.AtomFlagFiniteExact
	AtomFlagNumericOverflow       = core.AtomFlagNumericOverflow
	AtomFlagHasUpper              = core.AtomFlagHasUpper
	AtomFlagHasLower              = core.AtomFlagHasLower
	AtomFlagMixedCase             = core.AtomFlagMixedCase
	AtomFlagNonASCII              = core.AtomFlagNonASCII
	AtomFlagCJKOrIntlWord         = core.AtomFlagCJKOrIntlWord
	AtomFlagMixedScriptToken      = core.AtomFlagMixedScriptToken
	AtomFlagFullwidthFolded       = core.AtomFlagFullwidthFolded
	AtomFlagUnclosedQuote         = core.AtomFlagUnclosedQuote
	AtomFlagContainsEscape        = core.AtomFlagContainsEscape
	AtomFlagRepeatedLocalSym      = core.AtomFlagRepeatedLocalSym
	AtomFlagExactByteVerified     = core.AtomFlagExactByteVerified
	AtomFlagExternalClose         = core.AtomFlagExternalClose
	AtomFlagHexOctets             = core.AtomFlagHexOctets
	AtomFlagOctetTuple            = core.AtomFlagOctetTuple
	AtomFlagAlphaNumeric          = core.AtomFlagAlphaNumeric
	AtomFlagDottedPrefix          = core.AtomFlagDottedPrefix
	AtomFlagEmbeddedControl       = core.AtomFlagEmbeddedControl
	ScriptASCII                   = core.ScriptASCII
	ScriptLatinExt                = core.ScriptLatinExt
	ScriptHanCJK                  = core.ScriptHanCJK
	ScriptKanaHangul              = core.ScriptKanaHangul
	ScriptCyrillic                = core.ScriptCyrillic
	ScriptGreek                   = core.ScriptGreek
	ScriptArabicHeb               = core.ScriptArabicHeb
	ScriptFullwidth               = core.ScriptFullwidth
	ScriptMathCompat              = core.ScriptMathCompat
	ScriptOtherIntl               = core.ScriptOtherIntl
	OpNone                        = core.OpNone
	OpAdd                         = core.OpAdd
	OpSub                         = core.OpSub
	OpMul                         = core.OpMul
	OpDiv                         = core.OpDiv
	OpMod                         = core.OpMod
	OpEq                          = core.OpEq
	OpNeq                         = core.OpNeq
	OpLt                          = core.OpLt
	OpLte                         = core.OpLte
	OpGt                          = core.OpGt
	OpGte                         = core.OpGte
	OpIs                          = core.OpIs
	OpIsNot                       = core.OpIsNot
	OpLike                        = core.OpLike
	OpIn                          = core.OpIn
	OpBetween                     = core.OpBetween
	OpAnd                         = core.OpAnd
	OpOr                          = core.OpOr
	OpXor                         = core.OpXor
	OpNot                         = core.OpNot
	OpAssign                      = core.OpAssign
	OpColonKV                     = core.OpColonKV
	OpDot                         = core.OpDot
	OpNamespace                   = core.OpNamespace
	OpArrow                       = core.OpArrow
	OpPipe                        = core.OpPipe
	OpSemi                        = core.OpSemi
	OpComma                       = core.OpComma
	OpRedirect                    = core.OpRedirect
	OpBitAnd                      = core.OpBitAnd
	OpBitShift                    = core.OpBitShift
	OpConcat                      = core.OpConcat
	OpFilter                      = core.OpFilter
)

func BuildOrderPreservingMagKey(neg bool, sigDigits uint16, top14Mantissa uint64) uint64 {
	return core.BuildOrderPreservingMagKey(neg, sigDigits, top14Mantissa)
}

type (
	BoundaryMask     = core.BoundaryMask
	BoundaryStrength = core.BoundaryStrength
	BoundaryFlags    = core.BoundaryFlags
	BoundaryEvidence = core.BoundaryEvidence
)

const (
	BoundNone                 = core.BoundNone
	BoundWhitespace           = core.BoundWhitespace
	BoundWhitespaceRun        = core.BoundWhitespaceRun
	BoundLineBreak            = core.BoundLineBreak
	BoundCommentCandidate     = core.BoundCommentCandidate
	BoundString               = core.BoundString
	BoundQuote                = core.BoundQuote
	BoundIntraWord            = core.BoundIntraWord
	BoundNumIdent             = core.BoundNumIdent
	BoundOperator             = core.BoundOperator
	BoundBracket              = core.BoundBracket
	BoundTag                  = core.BoundTag
	BoundControlChar          = core.BoundControlChar
	BoundUnicodeSeparator     = core.BoundUnicodeSeparator
	BoundEncodingEscape       = core.BoundEncodingEscape
	BoundDecodeLayerDelta     = core.BoundDecodeLayerDelta
	BoundTypeChange           = core.BoundTypeChange
	BoundParameter            = core.BoundParameter
	BoundHTTPField            = core.BoundHTTPField
	BoundJSONContainer        = core.BoundJSONContainer
	BoundDocRegion            = core.BoundDocRegion
	BoundPhysicalChunk        = core.BoundPhysicalChunk
	BoundEOF                  = core.BoundEOF
	BoundTruncation           = core.BoundTruncation
	BoundUnparseable          = core.BoundUnparseable
	StrengthPhysicalChunk     = core.StrengthPhysicalChunk
	StrengthLexical           = core.StrengthLexical
	StrengthSemantic          = core.StrengthSemantic
	StrengthStructural        = core.StrengthStructural
	StrengthTransport         = core.StrengthTransport
	BoundFlagComplete         = core.BoundFlagComplete
	BoundFlagContinuous       = core.BoundFlagContinuous
	BoundFlagExplicit         = core.BoundFlagExplicit
	BoundFlagDecoded          = core.BoundFlagDecoded
	BoundFlagInferred         = core.BoundFlagInferred
	BoundFlagAmbiguous        = core.BoundFlagAmbiguous
	BoundFlagAllowsCombine    = core.BoundFlagAllowsCombine
	BoundFlagHardBarrier      = core.BoundFlagHardBarrier
	BoundFlagLowersConfidence = core.BoundFlagLowersConfidence
	BoundFlagCrossedChunk     = core.BoundFlagCrossedChunk
)

type (
	CallPredicate = core.CallPredicate
	CallNullTest  = core.CallNullTest
	GuardedCall   = core.GuardedCall
)

type (
	ProjectedChoice = core.ProjectedChoice
)

type (
	PatternTerm = core.PatternTerm
	PathTerm    = core.PathTerm
)

type (
	Column       = core.Column
	ColumnRecord = core.ColumnRecord
)

type (
	CountedValue  = core.CountedValue
	CountedPair   = core.CountedPair
	CountedRecord = core.CountedRecord
)

const (
	MaxFractionDigits  = core.MaxFractionDigits
	MaxDecimalExponent = core.MaxDecimalExponent
)

func DecimalIdentity(coefficient uint64, scale int16, negative bool) ([MaxVerifySpanBytes]byte, int) {
	return core.DecimalIdentity(coefficient, scale, negative)
}

type (
	NamedDeclaration = core.NamedDeclaration
)

type (
	Element  = core.Element
	Elements = core.Elements
)

type (
	EscapedOperand = core.EscapedOperand
	EscapedBinding = core.EscapedBinding
)

type (
	ScalarFilter = core.ScalarFilter
)

type (
	IdentifierField = core.IdentifierField
)

type (
	IdentifierPlan = core.IdentifierPlan
)

func CompileIdentifierPlan(additional []string) (*IdentifierPlan, error) {
	return core.CompileIdentifierPlan(additional)
}

func AdditionalClasses(classes uint64) uint64 { return core.AdditionalClasses(classes) }

type (
	IndexRewrite   = core.IndexRewrite
	AssignmentList = core.AssignmentList
	IndexKind      = core.IndexKind
	IndexStep      = core.IndexStep
	IndexOrder     = core.IndexOrder
)

const (
	IndexScalar   = core.IndexScalar
	IndexAppend   = core.IndexAppend
	IndexExplicit = core.IndexExplicit
	IndexMember   = core.IndexMember
)

type (
	InterpolationForm = core.InterpolationForm
	Interpolation     = core.Interpolation
)

const (
	DoubleBraceExpression   = core.DoubleBraceExpression
	SigilBraceExpression    = core.SigilBraceExpression
	PercentAngleExpression  = core.PercentAngleExpression
	AssignedAngleExpression = core.AssignedAngleExpression
	AssignedBraceExpression = core.AssignedBraceExpression
	PrefixedApplication     = core.PrefixedApplication
	SequenceApplication     = core.SequenceApplication
)

type (
	Invocation = core.Invocation
	Expression = core.Expression
)

type (
	FieldLayout = core.FieldLayout
)

const (
	MaxLayoutBytes = core.MaxLayoutBytes
)

type (
	EscapedLinePair = core.EscapedLinePair
)

type (
	LineRecord = core.LineRecord
)

type (
	LiteralForm    = core.LiteralForm
	LiteralBinding = core.LiteralBinding
)

type (
	MemberPath  = core.MemberPath
	MemberWrite = core.MemberWrite
)

type (
	MemberTable      = core.MemberTable
	MemberComparison = core.MemberComparison
)

type (
	MemberCall = core.MemberCall
)

type (
	Projection = core.Projection
)

type (
	PropertyList = core.PropertyList
)

type (
	WordApplication = core.WordApplication
)

type (
	QuotedOperand = core.QuotedOperand
)

type (
	CompositeKind   = core.CompositeKind
	FragmentKind    = core.FragmentKind
	FragmentMask    = core.FragmentMask
	CompositeFlags  = core.CompositeFlags
	CompositeAtom   = core.CompositeAtom
	Binding         = core.Binding
	GrammarIsland   = core.GrammarIsland
	LanguageID      = core.LanguageID
	LanguageMask    = core.LanguageMask
	LanguageSummary = core.LanguageSummary
)

const (
	CompNone                     = core.CompNone
	CompNumericComparison        = core.CompNumericComparison
	CompBinaryComparison         = core.CompBinaryComparison
	CompArithmeticExpr           = core.CompArithmeticExpr
	CompAssignmentExpr           = core.CompAssignmentExpr
	CompFunctionCall             = core.CompFunctionCall
	CompGroupExpr                = core.CompGroupExpr
	CompMemberAccess             = core.CompMemberAccess
	CompLogicalExpr              = core.CompLogicalExpr
	CompPredicateFragment        = core.CompPredicateFragment
	CompKeyValuePair             = core.CompKeyValuePair
	CompElementStart             = core.CompElementStart
	CompClosedElement            = core.CompClosedElement
	CompPipelineChain            = core.CompPipelineChain
	CompSubshellOrTemplate       = core.CompSubshellOrTemplate
	CompPathSequence             = core.CompPathSequence
	CompClause                   = core.CompClause
	NumCompositeKinds            = core.NumCompositeKinds
	FragNone                     = core.FragNone
	FragCompleteExpression       = core.FragCompleteExpression
	FragPartialExpression        = core.FragPartialExpression
	FragOpenExpression           = core.FragOpenExpression
	FragClosedExpression         = core.FragClosedExpression
	FragLeftOpenFragment         = core.FragLeftOpenFragment
	FragRightOpenFragment        = core.FragRightOpenFragment
	FragMissingOperand           = core.FragMissingOperand
	FragMissingOperator          = core.FragMissingOperator
	FragMissingTerminator        = core.FragMissingTerminator
	FragUnmatchedDelimiter       = core.FragUnmatchedDelimiter
	FragIncompleteCall           = core.FragIncompleteCall
	FragIncompleteStatement      = core.FragIncompleteStatement
	FragIsolatedPredicate        = core.FragIsolatedPredicate
	FragDetachedAttribute        = core.FragDetachedAttribute
	FragDetachedValue            = core.FragDetachedValue
	FragEmbeddedLanguageFragment = core.FragEmbeddedLanguageFragment
	FragAmbiguousFragment        = core.FragAmbiguousFragment
	NumFragmentKinds             = core.NumFragmentKinds
	CompFlagComplete             = core.CompFlagComplete
	CompFlagHasLowConfBound      = core.CompFlagHasLowConfBound
	CompFlagFromDecodedView      = core.CompFlagFromDecodedView
	CompFlagCascadedHigherOrd    = core.CompFlagCascadedHigherOrd
	CompFlagLeftExternalOpen     = core.CompFlagLeftExternalOpen
	CompFlagRightExternalOpen    = core.CompFlagRightExternalOpen
	CompFlagInsideDocFence       = core.CompFlagInsideDocFence
	LangSQL                      = core.LangSQL
	LangJavaScript               = core.LangJavaScript
	LangHTML                     = core.LangHTML
	LangShell                    = core.LangShell
	LangJSON                     = core.LangJSON
	LangXML                      = core.LangXML
	LangTemplate                 = core.LangTemplate
	LangURLParams                = core.LangURLParams
	LangLDAP                     = core.LangLDAP
	LangConfig                   = core.LangConfig
	LangProseDoc                 = core.LangProseDoc
	NumLanguages                 = core.NumLanguages
)

type (
	RelativePath = core.RelativePath
)

type (
	ScalarRows = core.ScalarRows
)

type (
	ScalarExpression = core.ScalarExpression
)

type (
	SymbolEntry = core.SymbolEntry
)

func DeclaredFieldCannotOverflowASCII(field []byte, mode InputMode) bool {
	return core.DeclaredFieldCannotOverflowASCII(field, mode)
}

type (
	EvalTruth              = core.EvalTruth
	ValueRelation          = core.ValueRelation
	StructuralRelationKind = core.StructuralRelationKind
	RelationFlags          = core.RelationFlags
	SemanticRelation       = core.SemanticRelation
	AbstractValue          = core.AbstractValue
)

const (
	TruthUnknown               = core.TruthUnknown
	TruthConstantTrue          = core.TruthConstantTrue
	TruthConstantFalse         = core.TruthConstantFalse
	TruthNull                  = core.TruthNull
	TruthInvalid               = core.TruthInvalid
	TruthOverflow              = core.TruthOverflow
	ValRelUnknown              = core.ValRelUnknown
	ValRelEqual                = core.ValRelEqual
	ValRelNotEqual             = core.ValRelNotEqual
	ValRelLess                 = core.ValRelLess
	ValRelGreater              = core.ValRelGreater
	ValRelComparable           = core.ValRelComparable
	ValRelNonComparable        = core.ValRelNonComparable
	ValRelNullOperand          = core.ValRelNullOperand
	ValRelDialectCoercion      = core.ValRelDialectCoercion
	StructRelNone              = core.StructRelNone
	StructParentChild          = core.StructParentChild
	StructOwnerAttribute       = core.StructOwnerAttribute
	StructOperatorOperand      = core.StructOperatorOperand
	StructCalleeArgument       = core.StructCalleeArgument
	StructDeclarationReference = core.StructDeclarationReference
	StructContainerMember      = core.StructContainerMember
	StructOpenClose            = core.StructOpenClose
	StructProducerConsumer     = core.StructProducerConsumer
	StructSourceDestination    = core.StructSourceDestination
	StructSameIdentity         = core.StructSameIdentity
	StructScopeLink            = core.StructScopeLink
	StructFieldViewLink        = core.StructFieldViewLink
	RelFlagSameScope           = core.RelFlagSameScope
	RelFlagDifferentScope      = core.RelFlagDifferentScope
	RelFlagSameField           = core.RelFlagSameField
	RelFlagDifferentField      = core.RelFlagDifferentField
	RelFlagSameView            = core.RelFlagSameView
	RelFlagDifferentView       = core.RelFlagDifferentView
	RelFlagExactByteVerified   = core.RelFlagExactByteVerified
	RelFlagConstantFolded      = core.RelFlagConstantFolded
	RelFlagCrossedLowConfBnd   = core.RelFlagCrossedLowConfBnd
)

type (
	StatementSequence = core.StatementSequence
)

type (
	ShortSpelling = core.ShortSpelling
	SpellingClass = core.SpellingClass
)

const (
	SpellingLatin   = core.SpellingLatin
	SpellingOther   = core.SpellingOther
	SpellingInvalid = core.SpellingInvalid
)

func ComparisonSymbol(r rune) (byte, SpellingClass) { return core.ComparisonSymbol(r) }

type (
	StatementTail = core.StatementTail
)

type (
	SymbolicString = core.SymbolicString
)

type (
	TaggedCallable = core.TaggedCallable
)

type (
	TextTransform = core.TextTransform
)

const (
	Base64ThenROT13  = core.Base64ThenROT13
	ROT13ThenBase64  = core.ROT13ThenBase64
	Base64ThenHex    = core.Base64ThenHex
	HexThenBase64    = core.HexThenBase64
	MaxTransferToken = core.MaxTransferToken
)

func MayHaveTextTransferASCII(raw []byte) bool { return core.MayHaveTextTransferASCII(raw) }

type (
	EpistemicTier  = core.EpistemicTier
	InputMode      = core.InputMode
	ReducerRoute   = core.ReducerRoute
	ViewKind       = core.ViewKind
	TransformMask  = core.TransformMask
	AnalysisStatus = core.AnalysisStatus
	ResourceBudget = core.ResourceBudget
	Config         = core.Config
	ResourceLedger = core.ResourceLedger
)

const (
	TierObservedFact         = core.TierObservedFact
	TierLexicalCandidate     = core.TierLexicalCandidate
	TierSyntaxStructure      = core.TierSyntaxStructure
	TierSemanticRelation     = core.TierSemanticRelation
	ModePayload              = core.ModePayload
	ModeQuery                = core.ModeQuery
	ModeForm                 = core.ModeForm
	ModeJSON                 = core.ModeJSON
	ModeHTTPField            = core.ModeHTTPField
	RouteFixedWindowA        = core.RouteFixedWindowA
	RouteShiftReduceB        = core.RouteShiftReduceB
	RouteMultiObserverC      = core.RouteMultiObserverC
	RouteHybridBC            = core.RouteHybridBC
	ViewRaw                  = core.ViewRaw
	ViewURL                  = core.ViewURL
	ViewJSON                 = core.ViewJSON
	ViewHTMLEntity           = core.ViewHTMLEntity
	ViewUnicodeFold          = core.ViewUnicodeFold
	NumViewKinds             = core.NumViewKinds
	TransformNone            = core.TransformNone
	TransformURLPercent      = core.TransformURLPercent
	TransformFormPlus        = core.TransformFormPlus
	TransformJSONEscape      = core.TransformJSONEscape
	TransformHTMLEntity      = core.TransformHTMLEntity
	TransformUnicodeCompat   = core.TransformUnicodeCompat
	TransformNested          = core.TransformNested
	TransformHypothesis      = core.TransformHypothesis
	TransformControl         = core.TransformControl
	StatusComplete           = core.StatusComplete
	StatusPartial            = core.StatusPartial
	StatusAmbiguous          = core.StatusAmbiguous
	StatusOverflowBytes      = core.StatusOverflowBytes
	StatusOverflowAtoms      = core.StatusOverflowAtoms
	StatusOverflowComposites = core.StatusOverflowComposites
	StatusOverflowDepth      = core.StatusOverflowDepth
	StatusOverflowCandidates = core.StatusOverflowCandidates
	StatusOverflowViews      = core.StatusOverflowViews
	StatusInvalidEncoding    = core.StatusInvalidEncoding
	StatusTruncated          = core.StatusTruncated
	StatusUnsupported        = core.StatusUnsupported
	AtomRingSize             = core.AtomRingSize
	BoundaryRingSize         = core.BoundaryRingSize
	CompositeRingSize        = core.CompositeRingSize
	MaxRetainedAtoms         = core.MaxRetainedAtoms
	MaxRetainedBounds        = core.MaxRetainedBounds
	MaxRetainedComps         = core.MaxRetainedComps
	MaxExprStackDepth        = core.MaxExprStackDepth
	MaxGrammarIslands        = core.MaxGrammarIslands
	MaxSymbolSlots           = core.MaxSymbolSlots
	MaxRelations             = core.MaxRelations
	MaxActiveViews           = core.MaxActiveViews
	MaxVerifySpanBytes       = core.MaxVerifySpanBytes
	MaxCarryBytes            = core.MaxCarryBytes
	GrammarShiftReduce       = core.GrammarShiftReduce
	GrammarLangObservers     = core.GrammarLangObservers
	GrammarProjection        = core.GrammarProjection
	GrammarCallsAndLiterals  = core.GrammarCallsAndLiterals
	GrammarSequences         = core.GrammarSequences
	GrammarApplication       = core.GrammarApplication
	GrammarStringsOnly       = core.GrammarStringsOnly
	GrammarASTSQL            = core.GrammarASTSQL
	GrammarASTMarkup         = core.GrammarASTMarkup
	GrammarASTShell          = core.GrammarASTShell
	GrammarASTTemplate       = core.GrammarASTTemplate
	GrammarASTPath           = core.GrammarASTPath
	GrammarASTCalls          = core.GrammarASTCalls
	GrammarASTAll            = core.GrammarASTAll
	GrammarCustom            = core.GrammarCustom
)

func DefaultBudget() ResourceBudget { return core.DefaultBudget() }

func DefaultConfig() Config { return core.DefaultConfig() }

type (
	Semantic32  = core.Semantic32
	Semantic64  = core.Semantic64
	Semantic128 = core.Semantic128
)

const (
	Version                  = core.Version
	DimSemantic32            = core.DimSemantic32
	DimSemantic64            = core.DimSemantic64
	DimSemantic128           = core.DimSemantic128
	DimControlInvalidFrac    = core.DimControlInvalidFrac
	DimCJKProseRatio         = core.DimCJKProseRatio
	DimMixedScriptToken      = core.DimMixedScriptToken
	DimFullwidthCompat       = core.DimFullwidthCompat
	DimBoundCommentRate      = core.DimBoundCommentRate
	DimBoundNumIdentZeroGap  = core.DimBoundNumIdentZeroGap
	DimBoundTagRate          = core.DimBoundTagRate
	DimBoundControlZWSP      = core.DimBoundControlZWSP
	DimBoundDecodeLayerDelta = core.DimBoundDecodeLayerDelta
	DimCompNumericComparison = core.DimCompNumericComparison
	DimCompBinaryComparison  = core.DimCompBinaryComparison
	DimCompArithmeticExpr    = core.DimCompArithmeticExpr
	DimCompFunctionCall      = core.DimCompFunctionCall
	DimCompMemberAccess      = core.DimCompMemberAccess
	DimCompPredicateFragment = core.DimCompPredicateFragment
	DimCompElementStart      = core.DimCompElementStart
	DimCompPipelineChain     = core.DimCompPipelineChain
	DimCompSubshellTemplate  = core.DimCompSubshellTemplate
	DimFragDetachedAttribute = core.DimFragDetachedAttribute
	DimTruthConstantTrue     = core.DimTruthConstantTrue
	DimVerifiedSameIdentity  = core.DimVerifiedSameIdentity
	DimIslandMaxSalience     = core.DimIslandMaxSalience
	DimIslandTop3Mean        = core.DimIslandTop3Mean
	DimStatusIncomplete      = core.DimStatusIncomplete
	DimLangSQL               = core.DimLangSQL
	DimLangJS                = core.DimLangJS
	DimLangHTML              = core.DimLangHTML
	DimLangShell             = core.DimLangShell
	DimLangJSON              = core.DimLangJSON
	DimLangXML               = core.DimLangXML
	DimLangTemplate          = core.DimLangTemplate
	DimLangURLKV             = core.DimLangURLKV
	DimLangLDAP              = core.DimLangLDAP
	DimLangConfig            = core.DimLangConfig
	DimLangProseDoc          = core.DimLangProseDoc
	DimLangAmbiguity         = core.DimLangAmbiguity
	DimLangConflict          = core.DimLangConflict
	DimLangEmbeddedTrans     = core.DimLangEmbeddedTrans
	DimDocMarkdownFence      = core.DimDocMarkdownFence
	DimIslandVsProseContrast = core.DimIslandVsProseContrast
)

func FeatureNames128() [DimSemantic128]string { return core.FeatureNames128() }

type (
	WordKind     = core.WordKind
	ArgumentWord = core.ArgumentWord
	ArgumentList = core.ArgumentList
)

const (
	WordUnknown        = core.WordUnknown
	WordSymbol         = core.WordSymbol
	WordNumber         = core.WordNumber
	WordQualified      = core.WordQualified
	WordPath           = core.WordPath
	WordModifier       = core.WordModifier
	WordQuoted         = core.WordQuoted
	WordBoundary       = core.WordBoundary
	WordOctets         = core.WordOctets
	WordExpansionOpen  = core.WordExpansionOpen
	WordExpansionClose = core.WordExpansionClose
	WordAnnotation     = core.WordAnnotation
)

type (
	Workspace = core.Workspace
)

func NewWorkspace() *Workspace { return core.NewWorkspace() }

func WorkspaceFixedBytes() uintptr { return core.WorkspaceFixedBytes() }

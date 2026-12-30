//go:build minirehs_regions

package secvec

import (
	"math/bits"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

// A cue is a necessary substring of a verifier on the current decoded
// view. It never establishes evidence. The same automaton
// records full literals and the exact byte set for this view.
type peelCue uint32

const (
	cueVM peelCue = 1 << iota
	cueScript
	cuePath
	cueShell
	cueUnion
	cueSQL
	cuePredicate
	cueDatabase
	cueDirect
	cueAction
	cueEmbed
	cueMail
	cueEntity
	cueTag
	cueReceiver
	cueBitCount = iota
)

// Keep the static scanner and the index for transformed bytes on the
// same literal vocabulary. A verifier can use any one of its anchors.
func visitPeelLiterals(add func(peelCue, ...string)) {
	add(cueVM, "@java.", "${jndi:", "#context", "@ognl.", "processbuilder")
	add(cueScript, "javascript:", "vbscript:", "/onerror=", "/onload=")
	add(cuePath, "../.", `..\..`, "etc/", "web-inf", "win.ini", "boot.ini", "ntuser.dat", `users\`, `\windows\`)
	add(cueShell, "whoami", "/bin/", "cmd.exe", "powershell", "cat ", "xp_cmdshell", "getent", "wget", "curl", "ls /etc", "$ifs", "set /a", "rm -rf")
	add(cueUnion, "union")
	add(cueSQL, "json_", "declare @", "from(select")
	add(cuePredicate, " or ", "\nor ", " and ", "waitfor", "pg_sleep", "benchmark", "extractvalue")
	add(cueDatabase, "$where", "$or:", "$ne:", "$gt:", "$gte:", "$lt:", "$lte:", "$regex:", ".insert(", ".find(", ".update(", ".remove(", ".drop(", ".delete", "while(", ":2.5.13.")
	add(cueDirect, "allow_url_include", "scripttimeout", "ev al", "eval", "select *", "=(select", "_memberaccess", "getruntime")
	add(cueAction, "alert", "prompt", "confirm", "eval", "atob", "fetch", "function", "settimeout", "setinterval", "document", "location", "innerhtml", "outerhtml", "throw")
	add(cueEmbed, "<script", "<iframe", "<object", "<embed", "<svg")
	add(cueMail, "\nrcpt", "\nmail", "\nvrfy", "\nexpn", "\nquit", "capability")
	add(cueEntity, "&lt;", "&gt;", "&tab;", "&lpar;", "&rpar;", "&quot;", "&apos;", "&colon;", "&newline;")
	add(cueTag, "<!--#", "<?php", "<!entity", "<#assign")
	add(cueReceiver, "window", "top[", "parent", "self", "frames", "this", "globalthis", "(+{}", "(![]")
}

// Only the immediate markup and direct parameter checks use this flag.
// Other recognizers (notably Base64 and percent peeling) must always
// consider their own view, even if no contiguous anchor survived here.
func immediatePeelLiterals() []string {
	const immediate = cueAction | cueShell | cueVM | cueDirect | cueSQL | cueDatabase | cueUnion | cueEmbed | cueEntity
	var words []string
	visitPeelLiterals(func(kind peelCue, literals ...string) {
		if kind&immediate != 0 {
			words = append(words, literals...)
		}
	})
	return append(words, "/onerror=", "/onload=", "&#", "(&(", "(|(")
}

func registerHTTPPeelCues(b *ragel.Builder, f *payloadFlagIDs) {
	f.httpExecutable = b.Flag("http_executable")
	b.RuleFlag(f.httpExecutable, ciLitGroup(b, immediatePeelLiterals()...))
}

// Low bits gate conditional checks. The remaining bits record the full
// (punctuation-sensitive, ASCII case-insensitive) dictionary predicates.
// These are facts about one spelling, never a classification.
const (
	peelContext = iota + cueBitCount
	peelOgnl
	peelJavaLang
	peelProcessBuilder
	peelMemberAccess
	peelGetRuntime
	peelJavaSystem
	peelJavaRuntime
	peelAllowInclude
	peelFlagSpace
	peelFlagPlus
	peelScriptTimeout
	peelSplitEval
	peelEval
	peelEvalSpace
	peelScriptTarget
	peelUnion
	peelSelect
	peelJsonExtract
	peelJsonDepth
	peelLogical
	peelDeclare
	peelDeclarationSource
	peelSubSelect
	peelSource
	peelOnErrorDouble
	peelOnErrorSingle
	peelOnLoadDouble
	peelParenEntity
	peelNumericEntity
	peelWhoami
	peelEcho
	peelListAnd
	peelListSemi
	peelListPipe
	peelWgetSemi
	peelCurlSemi
	peelWgetPipe
	peelCurlPipe
	peelRemoveTemp
	peelChmod
	peelHttp
	peelHttps
	peelIfs
	peelIfsOperand
	peelLookupHosts
	peelArithmetic
	peelCat
	peelDate
	peelWhile
	peelDateDelta
	peelAssign
	peelConstructor
	peelRuntimeObject
	peelExecDirective
	peelExecAttribute
	peelIncludeDirective
	peelIncludeAttribute
	peelEntity
	peelExternalSystem
	peelLocalFile
	peelJsScheme
	peelVbScheme
	peelOnErrorDoubleStart
	peelOnErrorSingleStart
	peelEventOperand
	peelSystemPath
	peelTerminatedPath
	peelWebDescriptor
	peelWindowsPath
	peelShellOperand
	peelUnionProjection
	peelSelectSleep
	peelPredicate
	peelOr
	peelExpression
	peelConcat
	peelCommentBang
	peelPipes
	peelDashes
	peelComment
	peelBracketSum
	peelBracketNot
	peelBracketTruthy
	peelBracketCast
	peelBracketBool
	peelOid
	peelAssignment
	peelQuotedEndDouble
	peelQuotedEndSingle
	peelParents
	peelParentsWin
	peelParent
	peelParentWin
	peelShare
	peelCloseHash
	peelFilter
	peelSubstitute
	peelWhere
	peelDb
	peelJsEscape
	peelScalarEscape
	peelBraces
	peelInterpolation
	peelSelectFrom
	peelNamedEntity
)

func visitPeelDictionary(add func(int, ...string)) {
	visitPeelLiterals(func(kind peelCue, words ...string) {
		if kind == cueEntity {
			add(peelNamedEntity, words...)
		}
		for _, word := range words {
			add(bits.TrailingZeros32(uint32(kind)), word[:4])
		}
	})
	add(peelContext, "#context")
	add(peelOgnl, "@ognl.")
	add(peelJavaLang, "@java.lang.")
	add(peelProcessBuilder, "processbuilder")
	add(peelMemberAccess, "_memberaccess")
	add(peelGetRuntime, "getruntime")
	add(peelJavaSystem, "@java.lang.system@")
	add(peelJavaRuntime, "@java.lang.runtime@")
	add(peelAllowInclude, "allow_url_include")
	add(peelFlagSpace, "-d ")
	add(peelFlagPlus, "-d+")
	add(peelScriptTimeout, "scripttimeout")
	add(peelSplitEval, "ev al")
	add(peelEval, "eval(")
	add(peelEvalSpace, "eval (")
	add(peelScriptTarget, "createobject", "wscript", "execute", "server.")
	add(peelUnion, "union")
	add(peelSelect, "select")
	add(peelJsonExtract, "json_extract(")
	add(peelJsonDepth, "json_depth(")
	add(peelLogical, " and ", " or ")
	add(peelDeclare, "declare @")
	add(peelDeclarationSource, "select @", "master.sys.", "system_user")
	add(peelSubSelect, "=(select ")
	add(peelSource, ".source")
	add(peelOnErrorDouble, `"/onerror="`)
	add(peelOnErrorSingle, `'/onerror='`)
	add(peelOnLoadDouble, `"/onload="`)
	add(peelParenEntity, "&lpar;")
	add(peelNumericEntity, "&#")
	add(peelWhoami, "whoami")
	add(peelEcho, "echo ")
	add(peelListAnd, "&& ls /etc")
	add(peelListSemi, "; ls /etc")
	add(peelListPipe, "| ls /etc")
	add(peelWgetSemi, ";wget http")
	add(peelCurlSemi, ";curl http")
	add(peelWgetPipe, "|wget http")
	add(peelCurlPipe, "|curl http")
	add(peelRemoveTemp, "rm -rf /tmp/")
	add(peelChmod, "chmod ")
	add(peelHttp, "http://")
	add(peelHttps, "https://")
	add(peelIfs, "$ifs")
	add(peelIfsOperand, "getent", "echo", "cat", "curl", "wget", "whoami", "$((")
	add(peelLookupHosts, "getent hosts", "getent+hosts")
	add(peelArithmetic, "set /a ")
	add(peelCat, "cat ")
	add(peelDate, "new date()")
	add(peelWhile, "while(")
	add(peelDateDelta, "-date", "curdate")
	add(peelAssign, "<#assign")
	add(peelConstructor, "?new()", "freemarker.template.utility.execute", "objectconstructor")
	add(peelRuntimeObject, "#context", "@ognl.", "processbuilder")
	add(peelExecDirective, "<!--#exec ")
	add(peelExecAttribute, "cmd=", "cgi=")
	add(peelIncludeDirective, "<!--#include ")
	add(peelIncludeAttribute, "file=", "virtual=")
	add(peelEntity, "<!entity")
	add(peelExternalSystem, "system ")
	add(peelLocalFile, "file://")
	add(peelJsScheme, "javascript:")
	add(peelVbScheme, "vbscript:")
	add(peelOnErrorDoubleStart, `"/onerror=`)
	add(peelOnErrorSingleStart, `'/onerror=`)
	add(peelEventOperand, "&lpar;", "&#", "alert", "prompt", "confirm")
	add(peelSystemPath, "etc/passwd", "etc/shadow", "web-inf/web.xml", "win.ini", "boot.ini", "ntuser.dat")
	add(peelTerminatedPath, "/etc/passwd\x00")
	add(peelWebDescriptor, "/web-inf/web.xml")
	add(peelWindowsPath, "ntuser.dat", `users\`, `\windows\`, "boot.ini", "win.ini")
	add(peelShellOperand, "cmd.exe /c", "cat /etc/passwd", "xp_cmdshell", "getent hosts", "getent+hosts", ";wget http", "|wget http", ";curl http", "|curl http", "&& ls /etc", "; ls /etc", "| ls /etc")
	add(peelUnionProjection, " from ", "null", "1,2")
	add(peelSelectSleep, "from(select(sleep(")
	add(peelPredicate, "waitfor delay", "pg_sleep(", "benchmark(", "extractvalue(")
	add(peelOr, "\nor ", " or ")
	add(peelExpression, "%{")
	add(peelConcat, `"&"`)
	add(peelCommentBang, "/*!")
	add(peelPipes, "||")
	add(peelDashes, "--")
	add(peelComment, "/*")
	add(peelBracketSum, "(+{}+[])")
	add(peelBracketNot, "(![]+[])")
	add(peelBracketTruthy, "[+!![]]")
	add(peelBracketCast, "[+!+[]]")
	add(peelBracketBool, "[!![]]")
	add(peelOid, ":2.5.13.")
	add(peelAssignment, ":=")
	add(peelQuotedEndDouble, "\")")
	add(peelQuotedEndSingle, "')")
	add(peelParents, "../../../")
	add(peelParentsWin, `..\..\`)
	add(peelParent, "../")
	add(peelParentWin, `..\`)
	add(peelShare, `$\`)
	add(peelCloseHash, ") #")
	add(peelFilter, "(&(", "(|(")
	add(peelSubstitute, "$(")
	add(peelWhere, "$where")
	add(peelDb, "db.")
	add(peelJsEscape, "\\u", "\\x")
	add(peelScalarEscape, "\\u00", "\\x")
	add(peelBraces, "{{")
	add(peelInterpolation, "#{")
	add(peelSelectFrom, "select * from ")

}

var peelDictionary = func() *ragel.LiteralMask {
	var spec []ragel.LiteralBit
	visitPeelDictionary(func(bit int, words ...string) {
		for _, word := range words {
			spec = append(spec, ragel.LiteralBit{Text: word, Bit: bit})
		}
	})
	return fieldplan.CompileFieldLiterals(spec)
}()

type peelFacts struct {
	ragel.LiteralView
	// View-local completion never travels with the shared literal facts.
	completed viewChecks
}

func (f *peelFacts) has(bit int) bool { return f.Bits[bit>>6]&(1<<(bit&63)) != 0 }
func (f *peelFacts) char(c byte) bool { return maskHas(&f.Mask, c) }
func (f *peelFacts) cues() peelCue    { return peelCue(f.Bits[0]) & ((1 << cueBitCount) - 1) }
func (f peelFacts) without(mask peelCue) peelFacts {
	f.Bits[0] &^= uint64(mask)
	return f
}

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

// A missing or partial track can never certify the absence of an escape.
func simpleEscapeSpelling(f ragel.LiteralProjection) bool {
	bits, ok := f.Following(transportEscapes)
	return ok && bits == 0
}

var headContinue = ragel.BuildByteSetMask("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")

var islandPrefix = func() *ragel.ASCIIClassifier {
	const trivia = "(?:[\\x00-\\x20\\x7f]|~~~|\x60\x60\x60|/\\*(?:[^*]|\\*+[^*/])*\\*+/|--[^\\r\\n]*[\\r\\n])*"
	var expr [len(islandHeadClasses)]string
	for i, words := range islandHeadClasses {
		var buf []byte
		buf = append(buf, trivia+"(?i:"...)
		for j, word := range words {
			if j > 0 {
				buf = append(buf, '|')
			}
			buf = append(buf, word...)
		}
		buf = append(buf, ')')
		expr[i] = string(buf)
	}
	return fieldplan.CompileWireForms(expr[:]...)
}()

var islandTrackClassifier = func() *ragel.TrackClassifier {
	tc, err := ragel.CompileWordPrefixClassifier(islandPrefix, ragel.TrackMaskRaw|ragel.TrackMaskDecoded, headContinue)
	if err != nil {
		panic(err)
	}
	return tc
}()

var fieldClasses = vecplan.CompileFieldClasses(productForms, hintForms)

var destinationLayout = vecplan.CompileDestinationLayout(viewPctLitUTF8, requestHexPlan, 3*maxProofBytes)

var documentTerms = vecplan.Documents()
var variantSignals = scalarSignals.CompileVariants(viewPctFormKeepNul, viewPctLitKeepNul, requestHexPlan,
	1<<roleFormVal|1<<roleQueryVal,
	1<<rolePath|1<<roleCookieVal|1<<roleCookiePair|1<<roleJSONVal|1<<roleOpaqueBody|1<<roleMultipartFilename|
		((1<<(roleHeaderCustom+1))-(1<<roleHeaderUA)),
	// Value and body-name consumers stop at maxProofBytes. Wider
	// records have a distinct split-tail grammar. A combined pair has
	// no such bound and retains the full subscription.
	[ragel.MaxFieldRoles]int{
		roleQueryVal: maxProofBytes, roleFormVal: maxProofBytes, roleJSONVal: maxProofBytes, roleOpaqueBody: maxProofBytes, roleMultipartFilename: maxProofBytes, roleIdentifierBody: maxProofBytes,
	},
)

var (
	displayClasses = vecplan.TextClasses(displayText)
	brandClasses   = vecplan.TextClasses(clientBrandList)
)

// Identifiers and pair records can inherit different source containers.
// They share the literal prefix until the selected transport diverges.
const inheritedLimitRoles = 1<<roleDefault | 1<<roleIdentifierBody | 1<<roleFormPair

var islandLimits = vecplan.ExpressionLimits(morpheme.LimitProofSpec(),
	inheritedLimitRoles|1<<roleOpaqueBody|1<<roleMultipartFilename,
	inheritedLimitRoles|1<<roleIdentifier|1<<roleFormVal|1<<roleQueryVal,
	inheritedLimitRoles|1<<roleJSONVal, viewPctFormUTF8)

var documentShapePlan = plans.DocumentShapes()

func registerRegionLiterals(b *ragel.Builder) {
	for _, p := range []*ragel.TextSubscription{displayClasses, brandClasses} {
		if err := b.ObserveText(p); err != nil {
			panic(err)
		}
	}
	if err := documentTerms.Declare(b, fieldLexMask, viewPctFormUTF8, vecplan.FieldTransportLimit); err != nil {
		panic(err)
	}
	const keyRoles = inheritedLimitRoles | 1<<roleIdentifier | 1<<roleQueryVal | 1<<roleFormVal | 1<<roleJSONVal | 1<<roleMultipartFilename | 1<<roleOpaqueBody
	// Only argument carriers can opt into row recognition. Other
	// fields can still supply a local delimited snippet.
	if err := b.ObserveLineShapes(documentShapePlan, keyRoles, ^uint64(0)); err != nil {
		panic(err)
	}
	// A scalar can be carried by any registered role. The consumer chooses
	// whether to use the relation after checking the role and field status.
	const structuredRoles = (uint64(1) << (roleOpaqueBody + 1)) - 1
	if err := b.ObserveKVList(httpAssignmentList, structuredRoles); err != nil {
		panic(err)
	}
	if err := vecplan.DeclareIslandViews(b, islandActivation,
		inheritedLimitRoles|1<<roleOpaqueBody|1<<roleMultipartFilename,
		inheritedLimitRoles|1<<roleIdentifier|1<<roleQueryVal|1<<roleFormVal,
		inheritedLimitRoles|1<<roleJSONVal); err != nil {
		panic(err)
	}
	if err := b.ObserveKeyFacts(islandJSONKeys, keyRoles); err != nil {
		panic(err)
	}
	if err := b.ObserveSymbolFold(islandLimits); err != nil {
		panic(err)
	}
	if err := b.ObserveMappedClassifier(vecplan.Caption(), viewPctFormUTF8); err != nil {
		panic(err)
	}
	if err := b.ObserveReferenceLayout(destinationLayout); err != nil {
		panic(err)
	}
	if err := scalarSignals.DeclareRecord(b, viewPctFormKeepNul, 3*maxProofBytes); err != nil {
		panic(err)
	}
	for _, p := range []*ragel.DeclarationPlan{lineDecls, configDecls, styleDecls} {
		if err := b.ObserveDeclarations(p); err != nil {
			panic(err)
		}
	}
	if err := b.ObservePairShape(cookiePairs, 1<<roleDefault|1<<roleIdentifier|1<<roleCookieVal|1<<roleCookiePair); err != nil {
		panic(err)
	}
	if err := b.ObserveRecords(recordForms); err != nil {
		panic(err)
	}
	if err := archiveLayout.Declare(b); err != nil {
		panic(err)
	}
	if err := b.ObserveElements(vecplan.Markup()); err != nil {
		panic(err)
	}
	if err := b.ObserveContainers(httpWireFormatPlan, true); err != nil {
		panic(err)
	}
	if err := b.ObserveVariants(variantSignals); err != nil {
		panic(err)
	}
	if err := fieldClasses.Declare(b); err != nil {
		panic(err)
	}
	if err := b.ObserveEndings(vecplan.FieldEndings()); err != nil {
		panic(err)
	}
	if err := b.ObserveEndings(vecplan.TargetEndings()); err != nil {
		panic(err)
	}
	b.ObserveMask(peelDictionary)
	b.ObserveMasks(fieldColdGateMask, fieldWireGateMask, httpScalarProofMask, businessVetoTerms.LiteralMask, scannerUserAgents.LiteralMask)
	if err := b.ObserveAnchors(fieldplan.Leads()); err != nil {
		panic(err)
	}
	if err := b.ObserveContext(fieldplan.WireEscape(), ragel.TrackMaskRaw); err != nil {
		panic(err)
	}
	if err := b.ObserveClassifier(destinationPrefix); err != nil {
		panic(err)
	}
	if err := b.ObserveClassifier(fieldDecodedClasses); err != nil {
		panic(err)
	}
	if err := b.ObserveClassifier(islandTrackClassifier); err != nil {
		panic(err)
	}
	if err := b.ObserveClassifier(fieldAnchorClassifier); err != nil {
		panic(err)
	}
	if err := b.ObserveWindows(cookieDecodedPosition); err != nil {
		panic(err)
	}
	if err := b.ObserveFollowing(transportEscapes); err != nil {
		panic(err)
	}
}

// Bind only the live track of the complete batch slot. A normalized
// span has its own alphabet and dictionary bits. Copy those facts
// before the scanner advances and keep completion local to each policy.
func (v *fieldProjections) projectParameterTrack(sc *ragel.Scratch, tr ragel.TrackKind, n int) {
	if n == 0 || n != sc.Stats.BytesTotal {
		return
	}
	bits, ok := sc.ObservedMask(tr, peelDictionary)
	if !ok {
		return
	}
	alphabet := &sc.Stats.RawByteMask
	if tr == ragel.TrackDecoded {
		if sc.Stats.NormLen != len(sc.NormBytes()) {
			return
		}
		alphabet = &sc.Stats.NormByteMask
	}
	v.peel[tr] = ragel.LiteralView{Bits: bits, Mask: *alphabet}
	v.peelReady |= 1 << tr
}

func peekPeelCues(b []byte) (f peelFacts) {
	peelDictionary.Observe(&f.LiteralView, b)
	return
}

// A shared scan can advance to another field with the same spelling.
// Reuse only the immutable Minirehs output. Each consumer separately
// chooses its policies and starts with an empty completion set.
func (v *fieldProjections) parameterFacts(b []byte, track uint8) peelFacts {
	if v == nil {
		return peekPeelCues(b)
	}
	bit := uint8(1) << track
	if v.peelReady&bit == 0 {
		v.peel[track] = peekPeelCues(b).LiteralView
		v.peelReady |= bit
	}
	return peelFacts{LiteralView: v.peel[track]}
}

var scalarEscapeLiterals = fieldplan.CompileFieldLiterals([]ragel.LiteralBit{
	{Bit: 0, Text: "\\u00"}, {Bit: 0, Text: "\\x"},
})

func (v *fieldProjections) hasScalarEscape(raw []byte) bool {
	if v != nil && v.peelReady&1 != 0 {
		f := v.parameterFacts(raw, 0)
		return f.has(peelScalarEscape)
	}
	return scalarEscapeLiterals.ContainsAny(raw)
}

// A partial output window cannot use the complete transfer mask.
// Its bounded dictionary reader already produces the exact alphabet,
// including punctuation and ASCII case, while resolving its anchors.
func (v *fieldProjections) containerPrefix(raw []byte, form bool, limit int, f *peelFacts) ([]byte, [4]uint64, bool) {
	p := containerPlan
	if form {
		p = formContainerPlan
	}
	b, m, _ := v.layer(raw, nil, form, p)
	if len(b) <= limit {
		return b, m, false
	}
	b = b[:limit:limit]
	*f = peekPeelCues(b)
	return b, f.Mask, true
}

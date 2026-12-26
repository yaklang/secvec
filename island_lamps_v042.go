package secvec

import (
	"bytes"
	"fmt"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/yaklang/secvec/morpheme"
)

// LampID enumerates the 24 unified declarative grammar-island ignition lamps
// shared identically between the zero-overhead L0–L4 production reactive path
// and the white-box FP/FN triage & corpus diagnostic scaffold.
type LampID uint8

const (
	// Container & Light Structure Group (0..3)
	LampJSONMembers   LampID = iota // JSON duplicate/conflicting member keys & message descriptors
	LampGraphQLSelect               // GraphQL query/mutation/subscription selection sets
	LampCountedMap                  // Counted serialization & column-mapped records
	LampConfigLayout                // Settings / configuration key-value & document layout

	// Core Injection Predicate Group (4..7)
	LampSQLPredicate  // SQL tautology, clause, comparison, filter, or guarded-call predicate
	LampSQLProjection // SQL SELECT/UNION projection & interrupted column lists
	LampNoSQLOp       // NoSQL $-operator predicates & indexed parameter rewrites
	LampQuotedSeq     // Semicolon-chained quoted statement sequences & quoted operands

	// Template & Expression Interpolation Group (8..9)
	LampTemplateTag  // Template control tags ({% ... %}, <% ... %>, <# ... #>)
	LampTemplateExpr // Inline expression evaluation ({{ ... }}, ${ ... }, #{ ... }, %{ ... })

	// Markup & Script Invocation Group (10..13)
	LampHTMLMarkup    // HTML/XML active tags, executable event attributes, <!ENTITY
	LampJSMemberCall  // Receiver .method(...) / :call(...) chains & script relays
	LampStylesheetXML // Qualified XML / XSLT stylesheet processing instructions
	LampTaggedCall    // Backtick tagged template literal invocations (tag`...`)

	// Command & Path Navigation Group (14..17)
	LampShellDispatch // Shell pipelines, control separators, $()/`...` subshells, word applications
	LampMemberWrite   // Prototype / classLoader member-path writes (__proto__, constructor.prototype)
	LampRelativePath  // Relative path traversal (../, ..\) & network/file library references
	LampServiceURL    // Scheme/authority navigation, dict/gopher service URLs, route bindings

	// Long-Tail Cold Production Group (18..23)
	LampEscapedLinePair // Escaped CRLF / single-NUL JSON/header line pairs
	LampCtrlDelimPred   // Control-character-delimited SQL predicates
	LampLiteralPctCall  // Literal '%' null-test / formatted property calls
	LampTextTransfer    // Inline Base64 / Hex text-transfer encoded grammar islands
	LampHypothesis2x    // Speculative second-layer percent/compact decoding in JSON/Form
	LampBracketOverflow // Deep bracket/nesting overflow guard (>= MaxExprStackDepth)

	NumIslandLamps = 24
)

// LampMask is a 24-bit register bitset of LampIDs (0 heap allocations).
type LampMask uint32

const (
	AllLampsMask LampMask = (1 << NumIslandLamps) - 1

	ColdLampsMask LampMask = (1 << LampEscapedLinePair) |
		(1 << LampCtrlDelimPred) |
		(1 << LampLiteralPctCall) |
		(1 << LampStylesheetXML) |
		(1 << LampTextTransfer) |
		(1 << LampHypothesis2x)

	StructureOnlyLampsMask LampMask = (1 << LampJSONMembers) |
		(1 << LampGraphQLSelect) |
		(1 << LampCountedMap) |
		(1 << LampConfigLayout) |
		(1 << LampBracketOverflow)

	PredicateLampsMask LampMask = (1 << LampSQLPredicate) |
		(1 << LampSQLProjection) |
		(1 << LampNoSQLOp) |
		(1 << LampQuotedSeq) |
		(1 << LampHTMLMarkup) |
		(1 << LampJSMemberCall) |
		(1 << LampShellDispatch)
)

func LampBit(id LampID) LampMask {
	if id >= NumIslandLamps {
		return 0
	}
	return 1 << uint(id)
}

func (m LampMask) Has(id LampID) bool       { return m&LampBit(id) != 0 }
func (m LampMask) HasAny(sub LampMask) bool { return m&sub != 0 }

var lampNames = [NumIslandLamps]string{
	LampJSONMembers:     "LampJSONMembers",
	LampGraphQLSelect:   "LampGraphQLSelect",
	LampCountedMap:      "LampCountedMap",
	LampConfigLayout:    "LampConfigLayout",
	LampSQLPredicate:    "LampSQLPredicate",
	LampSQLProjection:   "LampSQLProjection",
	LampNoSQLOp:         "LampNoSQLOp",
	LampQuotedSeq:       "LampQuotedSeq",
	LampTemplateTag:     "LampTemplateTag",
	LampTemplateExpr:    "LampTemplateExpr",
	LampHTMLMarkup:      "LampHTMLMarkup",
	LampJSMemberCall:    "LampJSMemberCall",
	LampStylesheetXML:   "LampStylesheetXML",
	LampTaggedCall:      "LampTaggedCall",
	LampShellDispatch:   "LampShellDispatch",
	LampMemberWrite:     "LampMemberWrite",
	LampRelativePath:    "LampRelativePath",
	LampServiceURL:      "LampServiceURL",
	LampEscapedLinePair: "LampEscapedLinePair",
	LampCtrlDelimPred:   "LampCtrlDelimPred",
	LampLiteralPctCall:  "LampLiteralPctCall",
	LampTextTransfer:    "LampTextTransfer",
	LampHypothesis2x:    "LampHypothesis2x",
	LampBracketOverflow: "LampBracketOverflow",
}

var lampGroups = [NumIslandLamps]string{
	LampJSONMembers:     "ContainerStructure",
	LampGraphQLSelect:   "ContainerStructure",
	LampCountedMap:      "ContainerStructure",
	LampConfigLayout:    "ContainerStructure",
	LampSQLPredicate:    "CorePredicate",
	LampSQLProjection:   "CorePredicate",
	LampNoSQLOp:         "CorePredicate",
	LampQuotedSeq:       "CorePredicate",
	LampTemplateTag:     "TemplateExpr",
	LampTemplateExpr:    "TemplateExpr",
	LampHTMLMarkup:      "MarkupScript",
	LampJSMemberCall:    "MarkupScript",
	LampStylesheetXML:   "MarkupScript",
	LampTaggedCall:      "MarkupScript",
	LampShellDispatch:   "CommandNav",
	LampMemberWrite:     "CommandNav",
	LampRelativePath:    "CommandNav",
	LampServiceURL:      "CommandNav",
	LampEscapedLinePair: "ColdLongTail",
	LampCtrlDelimPred:   "ColdLongTail",
	LampLiteralPctCall:  "ColdLongTail",
	LampTextTransfer:    "ColdLongTail",
	LampHypothesis2x:    "ColdLongTail",
	LampBracketOverflow: "ColdLongTail",
}

func (id LampID) String() string {
	if id < NumIslandLamps {
		return lampNames[id]
	}
	return fmt.Sprintf("LampID(%d)", id)
}

func (id LampID) Group() string {
	if id < NumIslandLamps {
		return lampGroups[id]
	}
	return "Unknown"
}

func (m LampMask) Names() []string {
	if m == 0 {
		return nil
	}
	var out []string
	for id := LampID(0); id < NumIslandLamps; id++ {
		if m.Has(id) {
			out = append(out, id.String())
		}
	}
	return out
}

// IslandLevel records the highest L0–L4 reactive evaluation tier entered by a field.
type IslandLevel uint8

const (
	IslandLevelNone        IslandLevel = iota // Ineligible field (e.g. Header/Cookie/Path/Identifier)
	IslandLevelL0Silent                       // L0 O(1) physical byte-mask silence (0 structural delimiters)
	IslandLevelL1Filtered                     // L1 1..X logical-byte Micro-DFA filtered (LitMask == 0)
	IslandLevelL2MicroScan                    // L2 zero-Workspace dedicated micro-scanner certified clean
	IslandLevelL3Workspace                    // L3 ActiveGrammars on-demand morpheme.Workspace evaluated
	IslandLevelL4ColdPath                     // L4 rare (<0.05%) cold-path production evaluated
)

func (lv IslandLevel) String() string {
	switch lv {
	case IslandLevelNone:
		return "NONE"
	case IslandLevelL0Silent:
		return "L0_SILENT"
	case IslandLevelL1Filtered:
		return "L1_MICRO_DFA_FILTERED"
	case IslandLevelL2MicroScan:
		return "L2_MICRO_SCANNER"
	case IslandLevelL3Workspace:
		return "L3_ACTIVE_WORKSPACE"
	case IslandLevelL4ColdPath:
		return "L4_COLD_PRODUCTION"
	default:
		return fmt.Sprintf("LEVEL_%d", lv)
	}
}

// FNTriageBucket classifies false negatives into the 3 actionable white-box root causes.
type FNTriageBucket string

const (
	FNTriageNotApplicable     FNTriageBucket = ""
	FNTriageAligned           FNTriageBucket = "ALIGNED_DETECTED"
	FNTriageL1DarkLamp        FNTriageBucket = "[FN-L1: DARK_LAMP_IGNITION_MISS]"
	FNTriageL2GrammarMiss     FNTriageBucket = "[FN-L2: GRAMMAR_REDUCTION_MISS]"
	FNTriageL3ModelSuppressed FNTriageBucket = "[FN-L3: DOWNSTREAM_MODEL_SUPPRESSED]"
)

// FPTriageBucket classifies false positives by whether L1 pseudo-prefix or L3 syntax disambiguation is responsible.
type FPTriageBucket string

const (
	FPTriageNotApplicable       FPTriageBucket = ""
	FPTriageAligned             FPTriageBucket = "ALIGNED_BENIGN"
	FPTriageL1PseudoPrefix      FPTriageBucket = "[FP-L1: PSEUDO_PREFIX_IGNITION]"
	FPTriageL3BenignSyntaxNoEsc FPTriageBucket = "[FP-L3: BENIGN_SYNTAX_NO_ESCAPE_DISAMBIGUATION]"
	FPTriageNonIslandDownstream FPTriageBucket = "[FP-MODEL: NON_ISLAND_BEHAVIOR_OR_FOREST_FP]"
)

// IslandLampHit records the exact wire byte window and unescaped logical sequence that ignited a LampID.
type IslandLampHit struct {
	Lamp           string `json:"lamp"`
	LampID         LampID `json:"lamp_id"`
	WireSpan       [2]int `json:"wire_span"`
	RawExcerpt     string `json:"raw_excerpt"`
	LogicalExcerpt string `json:"logical_excerpt"`
}

type IslandAtomSummary struct {
	Index   int    `json:"index"`
	Kind    string `json:"kind"`
	Span    [2]int `json:"span"`
	Excerpt string `json:"excerpt"`
	Decoded bool   `json:"decoded,omitempty"`
}

type IslandDimScore struct {
	Dim   int     `json:"dim"`
	Name  string  `json:"name"`
	Value float32 `json:"value"`
}

type IslandFieldDiag struct {
	Execution         *FieldExecution     `json:"execution,omitempty"`
	Index             int                 `json:"index"`
	Location          string              `json:"location"`
	Name              string              `json:"name"`
	RawLen            int                 `json:"raw_len"`
	ZeroSignalSkip    bool                `json:"zero_signal_skipped,omitempty"`
	Level             string              `json:"level"`
	LevelID           IslandLevel         `json:"level_id"`
	LitMask           uint32              `json:"lit_mask"`
	LitLamps          []string            `json:"lit_lamps,omitempty"`
	YieldMask         uint32              `json:"yield_mask"`
	YieldLamps        []string            `json:"yield_lamps,omitempty"`
	ForcedYieldFamily string              `json:"forced_yield_family,omitempty"`
	ForcedYieldSpan   [2]int              `json:"forced_yield_span,omitempty"`
	ForcedYield       uint32              `json:"forced_yield_mask,omitempty"`
	ForcedLamps       []string            `json:"forced_yield_lamps,omitempty"`
	DarkLamps         []string            `json:"dark_lamps,omitempty"`
	ActiveGrammars    uint32              `json:"active_grammars,omitempty"`
	Hits              []IslandLampHit     `json:"ignition_hits,omitempty"`
	YieldFamily       string              `json:"yield_family,omitempty"`
	YieldSpan         [2]int              `json:"yield_span,omitempty"`
	Recover           bool                `json:"recover,omitempty"`
	Atoms             []IslandAtomSummary `json:"atoms,omitempty"`
	StackStall        string              `json:"stack_stall,omitempty"`
}

type IslandSingleDiagReport struct {
	Surface        string  `json:"surface"` // "payload" or "http"
	Mode           string  `json:"mode"`
	Expected       string  `json:"expected,omitempty"`
	ReactiveAlert  bool    `json:"reactive_alert"`
	ReactiveReview bool    `json:"reactive_review"`
	ReactiveFamily string  `json:"reactive_family,omitempty"`
	ReactiveSource string  `json:"reactive_source,omitempty"`
	ReactiveRisk   float32 `json:"reactive_risk"`
	// Only HTTP runs a second detector. Payload forcing reports grammar
	// candidates alone, independent of the production verdict.
	ForcedVerdictAvailable bool              `json:"forced_verdict_available"`
	ForcedAlert            bool              `json:"forced_alert"`
	ForcedReview           bool              `json:"forced_review"`
	ForcedFamily           string            `json:"forced_family,omitempty"`
	ForcedRisk             float32           `json:"forced_risk"`
	LitMaskUnion           uint32            `json:"lit_mask_union"`
	LitLamps               []string          `json:"lit_lamps,omitempty"`
	YieldMaskUnion         uint32            `json:"yield_mask_union"`
	YieldLamps             []string          `json:"yield_lamps,omitempty"`
	ForcedYieldMask        uint32            `json:"forced_yield_mask_union"`
	DarkLampMask           uint32            `json:"dark_lamp_mask"`
	DarkLamps              []string          `json:"dark_lamps,omitempty"`
	FNBucket               FNTriageBucket    `json:"fn_bucket,omitempty"`
	FPBucket               FPTriageBucket    `json:"fp_bucket,omitempty"`
	Diagnosis              string            `json:"diagnosis"`
	ActivatedDims          []IslandDimScore  `json:"activated_dims,omitempty"`
	SuppressedDims         []IslandDimScore  `json:"suppressed_dims,omitempty"`
	Fields                 []IslandFieldDiag `json:"fields,omitempty"`
}

type IslandLampStats struct {
	LampID            LampID  `json:"lamp_id"`
	Lamp              string  `json:"lamp"`
	Group             string  `json:"group"`
	LitCount          int64   `json:"lit_count"`
	YieldCount        int64   `json:"yield_count"`
	DryFireRate       float64 `json:"dry_fire_rate"`
	ImpactCount       int64   `json:"impact_count"`
	TotalMs           float64 `json:"total_ms"`
	LegacyLitCount    int64   `json:"legacy_lit_count,omitempty"`
	LegacyDryFireRate float64 `json:"legacy_dry_fire_rate,omitempty"`
	LitReductionPct   float64 `json:"lit_reduction_pct,omitempty"`
}

type IslandFunnelStats struct {
	TotalRequests      int64   `json:"total_requests"`
	TotalFields        int64   `json:"total_fields"`
	IneligibleFields   int64   `json:"ineligible_fields"`
	ZeroSignalSkipped  int64   `json:"zero_signal_skipped"`
	EligibleQueryBody  int64   `json:"eligible_query_body_fields"`
	L0SilentCount      int64   `json:"l0_silent_count"`
	L1FilteredCount    int64   `json:"l1_filtered_count"`
	L2MicroScanCount   int64   `json:"l2_micro_scan_count"`
	L3WorkspaceCount   int64   `json:"l3_workspace_count"`
	L4ColdPathCount    int64   `json:"l4_cold_path_count"`
	WorkspaceBypassPct float64 `json:"workspace_bypass_pct"`
}

type IslandOracleDiff struct {
	RequestIndex   int      `json:"request_index"`
	Label          string   `json:"label,omitempty"`
	ReactiveAlert  bool     `json:"reactive_alert"`
	ForcedAlert    bool     `json:"forced_alert"`
	ReactiveFamily string   `json:"reactive_family,omitempty"`
	ForcedFamily   string   `json:"forced_family,omitempty"`
	DarkLamps      []string `json:"dark_lamps,omitempty"`
}

type IslandCorpusProfileReport struct {
	Format            string             `json:"format"`
	CompareLegacy     bool               `json:"compare_legacy"`
	OracleVerified    bool               `json:"oracle_verified"`
	DarkLampBugs      int                `json:"dark_lamp_bugs"`
	AlertDriftCount   int                `json:"alert_drift_count"`
	ElapsedMs         float64            `json:"elapsed_ms"`
	Funnel            IslandFunnelStats  `json:"funnel"`
	Lamps             []IslandLampStats  `json:"lamps"`
	OracleDiffSamples []IslandOracleDiff `json:"oracle_diff_samples,omitempty"`
}

// ============================================================================
// L1 Branchless 1..X Logical-Byte Micro-DFA with Intermediate Disambiguation States
// (~2.5 KB L1-Cache Resident Table: 64 states x 32 ECs = 2,048 B + 256 B + 256 B)
// ============================================================================

const (
	ecOther uint8 = iota
	ecSpace
	ecLine
	ecCtrl
	ecWord        // Ordinary identifier / natural CJK & multilingual word
	ecSQLStrongKw // SELECT, UNION, WAITFOR, RLIKE, REGEXP, HAVING, DECLARE
	ecSQLConnKw   // OR, AND, XOR, WHERE, FROM, LIKE, IS, BETWEEN, CASE, WHEN, INTO, DIV, MOD, NOT, NULL
	ecSQLFuncKw   // SLEEP, PG_SLEEP, BENCHMARK, EXTRACTVALUE, UPDATEXML, IF, CHAR, CHR, CONCAT, SUBSTR, CAST, ...
	ecGraphQLKw   // query, mutation, subscription, fragment
	ecProtoKw     // __proto__, prototype, constructor, classLoader, Object, class
	ecJSSinkKw    // alert, confirm, prompt, eval, Function, setTimeout, setInterval, atob, import, system, exec, ...
	ecShellHeadKw // sh, bash, cmd, curl, wget, nc, whoami, uname, cat, id, ping, nslookup, powershell, entity, stylesheet
	ecNum         // [0-9]+
	ecSQuote      // '\''
	ecDQuote      // '"'
	ecBQuote      // '`'
	ecLParen      // '('
	ecRParen      // ')'
	ecLBrace      // '{'
	ecRBrace      // '}'
	ecLBrack      // '['
	ecRBrack      // ']'
	ecLt          // '<'
	ecGt          // '>'
	ecEq          // '='
	ecPct         // '%'
	ecDollar      // '$'
	ecHash        // '#'
	ecSemi        // ';'
	ecPipeAmp     // '|', '&'
	ecSlash       // '/', '\\'
	ecDotColon    // '.', ':'
	numL1EC       = 32
)

const (
	sIdle           uint8 = iota
	sLBrace               // '{'
	sDollar               // '$'
	sHash                 // '#'
	sPct                  // '%'
	sLt                   // '<'
	sLtBangOrQ            // '<!' or '<?'
	sDot1                 // '.'
	sDot2                 // '..'
	sValLHS               // Num | RParen | RBrack (value expression LHS)
	sValSpace             // ValLHS followed by Space
	sQuote                // '\'' or '"'
	sWord                 // Ordinary word (NOT followed by space yet)
	sWordSpace            // Ordinary word followed by Space ('word (...' stays DARK!)
	sWordDotOrColon       // 'word.' or 'word:'
	sMemberCallee         // 'word.method' (lights LampJSMemberCall ONLY on adjacent '('!)
	sSQLFuncCand          // SQL function name ('if', 'sleep', 'char' -> lights LampSQLPredicate ONLY on '('!)
	sSQLSelectCand        // Strong SQL clause ('select', 'union', 'waitfor' -> lights on operand/star/quote/paren)
	sProseSQLConn         // Intermediate state: 'Word Space (or|and|from|is|like)' -> stays DARK on plain prose, lights on num/quote/cmp/paren!
	sJSSinkCand           // JS/Exec sink ('alert', 'eval', 'system' -> lights LampJSMemberCall on '('!)
	sRelGtPending         // Intermediate state: valid LHS followed by '>' (not '->'/'=>'/tag-close) -> lights ONLY on RHS operand or '='!
	sSemiOrPipe           // ';' or '|'
	sSemiQuote            // ';' ... quote
	sBQuote               // '`'
)

var (
	l1DFA     [64][32]uint8
	l1Emit    [64]uint32
	l1ASCIIEC [256]uint8
)

func init() {
	for c := 0; c < 256; c++ {
		switch {
		case c == ' ' || c == '\t':
			l1ASCIIEC[c] = ecSpace
		case c == '\r' || c == '\n':
			l1ASCIIEC[c] = ecLine
		case c < 0x20 || c == 0x7f:
			l1ASCIIEC[c] = ecCtrl
		case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_':
			l1ASCIIEC[c] = ecWord
		case c >= '0' && c <= '9':
			l1ASCIIEC[c] = ecNum
		case c == '\'':
			l1ASCIIEC[c] = ecSQuote
		case c == '"':
			l1ASCIIEC[c] = ecDQuote
		case c == '`':
			l1ASCIIEC[c] = ecBQuote
		case c == '(':
			l1ASCIIEC[c] = ecLParen
		case c == ')':
			l1ASCIIEC[c] = ecRParen
		case c == '{':
			l1ASCIIEC[c] = ecLBrace
		case c == '}':
			l1ASCIIEC[c] = ecRBrace
		case c == '[':
			l1ASCIIEC[c] = ecLBrack
		case c == ']':
			l1ASCIIEC[c] = ecRBrack
		case c == '<':
			l1ASCIIEC[c] = ecLt
		case c == '>':
			l1ASCIIEC[c] = ecGt
		case c == '=':
			l1ASCIIEC[c] = ecEq
		case c == '%':
			l1ASCIIEC[c] = ecPct
		case c == '$':
			l1ASCIIEC[c] = ecDollar
		case c == '#':
			l1ASCIIEC[c] = ecHash
		case c == ';':
			l1ASCIIEC[c] = ecSemi
		case c == '|' || c == '&':
			l1ASCIIEC[c] = ecPipeAmp
		case c == '/' || c == '\\':
			l1ASCIIEC[c] = ecSlash
		case c == '.' || c == ':':
			l1ASCIIEC[c] = ecDotColon
		default:
			l1ASCIIEC[c] = ecOther
		}
	}

	// Terminal emission states (indices 32..50): note eJSMemberCall and eSQLFuncCall are strictly decoupled!
	const (
		eTemplateTag uint8 = 32 + iota
		eTemplateExpr
		eNoSQLOp
		eShellSub
		eHTMLMarkup
		eStylesheetXML
		eRelativePath
		eSQLPred
		eSQLPredProj
		eSQLFuncCall
		eGraphQL
		eProtoWrite
		eJSMemberCall
		eTaggedCall
		eQuotedSeq
		eCtrlPred
	)

	l1Emit[eTemplateTag] = uint32(LampBit(LampTemplateTag) | LampBit(LampTemplateExpr))
	l1Emit[eTemplateExpr] = uint32(LampBit(LampTemplateExpr))
	l1Emit[eNoSQLOp] = uint32(LampBit(LampNoSQLOp))
	l1Emit[eShellSub] = uint32(LampBit(LampShellDispatch))
	l1Emit[eHTMLMarkup] = uint32(LampBit(LampHTMLMarkup))
	l1Emit[eStylesheetXML] = uint32(LampBit(LampStylesheetXML) | LampBit(LampHTMLMarkup))
	l1Emit[eRelativePath] = uint32(LampBit(LampRelativePath))
	l1Emit[eSQLPred] = uint32(LampBit(LampSQLPredicate))
	l1Emit[eSQLPredProj] = uint32(LampBit(LampSQLPredicate) | LampBit(LampSQLProjection))
	l1Emit[eSQLFuncCall] = uint32(LampBit(LampSQLPredicate))
	l1Emit[eGraphQL] = uint32(LampBit(LampGraphQLSelect))
	l1Emit[eProtoWrite] = uint32(LampBit(LampMemberWrite))
	l1Emit[eJSMemberCall] = uint32(LampBit(LampJSMemberCall)) // Strictly unbound from LampSQLPredicate!
	l1Emit[eTaggedCall] = uint32(LampBit(LampTaggedCall) | LampBit(LampShellDispatch))
	l1Emit[eQuotedSeq] = uint32(LampBit(LampQuotedSeq) | LampBit(LampSQLPredicate))
	l1Emit[eCtrlPred] = uint32(LampBit(LampCtrlDelimPred) | LampBit(LampSQLPredicate))

	// Base transitions from sIdle (note: ecGt defaults to sIdle, NEVER eSQLPred!).
	setBase := func(st uint8) {
		l1DFA[st][ecLBrace] = sLBrace
		l1DFA[st][ecDollar] = sDollar
		l1DFA[st][ecHash] = sHash
		l1DFA[st][ecPct] = sPct
		l1DFA[st][ecLt] = sLt
		l1DFA[st][ecGt] = sIdle
		l1DFA[st][ecNum] = sValLHS
		l1DFA[st][ecRParen] = sValLHS
		l1DFA[st][ecRBrack] = sValLHS
		l1DFA[st][ecSQuote] = sQuote
		l1DFA[st][ecDQuote] = sQuote
		l1DFA[st][ecBQuote] = sBQuote
		l1DFA[st][ecWord] = sWord
		l1DFA[st][ecSQLStrongKw] = sSQLSelectCand
		l1DFA[st][ecSQLConnKw] = sProseSQLConn
		l1DFA[st][ecSQLFuncKw] = sSQLFuncCand
		l1DFA[st][ecGraphQLKw] = eGraphQL
		l1DFA[st][ecProtoKw] = eProtoWrite
		l1DFA[st][ecJSSinkKw] = sJSSinkCand
		l1DFA[st][ecShellHeadKw] = sWord
		l1DFA[st][ecSemi] = sSemiOrPipe
		l1DFA[st][ecPipeAmp] = sSemiOrPipe
		l1DFA[st][ecCtrl] = eCtrlPred
	}
	for st := uint8(0); st < 64; st++ {
		setBase(st)
	}

	// '{' -> '{{' (TemplateExpr) or '{%' (TemplateTag); '{"' / '{'' stays benign JSON key open!
	l1DFA[sLBrace][ecLBrace] = eTemplateExpr
	l1DFA[sLBrace][ecPct] = eTemplateTag

	// '$' -> '${' (TemplateExpr), '$(' (ShellDispatch), '$word' (NoSQLOp)
	l1DFA[sDollar][ecLBrace] = eTemplateExpr
	l1DFA[sDollar][ecLParen] = eShellSub
	l1DFA[sDollar][ecWord] = eNoSQLOp
	l1DFA[sDollar][ecSQLConnKw] = eNoSQLOp
	l1DFA[sDollar][ecSQLStrongKw] = eNoSQLOp
	l1DFA[sDollar][ecSQLFuncKw] = eNoSQLOp
	l1DFA[sDollar][ecSQuote] = eShellSub

	// '#' -> '#{' (TemplateExpr); '%' -> '%{' (TemplateExpr)
	l1DFA[sHash][ecLBrace] = eTemplateExpr
	l1DFA[sPct][ecLBrace] = eTemplateExpr

	// '<' -> '<%' / '<#' (TemplateTag), '<word' / '</' (HTMLMarkup), '<=' / '<>' / '<num' / '<quote' (SQLPred)
	l1DFA[sLt][ecPct] = eTemplateTag
	l1DFA[sLt][ecHash] = eTemplateTag
	l1DFA[sLt][ecWord] = eHTMLMarkup
	l1DFA[sLt][ecSQLStrongKw] = eHTMLMarkup
	l1DFA[sLt][ecSQLConnKw] = eHTMLMarkup
	l1DFA[sLt][ecSQLFuncKw] = eHTMLMarkup
	l1DFA[sLt][ecGraphQLKw] = eHTMLMarkup
	l1DFA[sLt][ecProtoKw] = eHTMLMarkup
	l1DFA[sLt][ecJSSinkKw] = eHTMLMarkup
	l1DFA[sLt][ecShellHeadKw] = eHTMLMarkup
	l1DFA[sLt][ecSlash] = eHTMLMarkup
	l1DFA[sLt][ecOther] = sLtBangOrQ // '<!' or '<?'
	l1DFA[sLt][ecEq] = eSQLPred
	l1DFA[sLt][ecGt] = eSQLPred // '<>' SQL not-equal
	l1DFA[sLt][ecNum] = eSQLPred
	l1DFA[sLt][ecSQuote] = eSQLPred
	l1DFA[sLt][ecDQuote] = eSQLPred

	l1DFA[sLtBangOrQ][ecWord] = eStylesheetXML
	l1DFA[sLtBangOrQ][ecShellHeadKw] = eStylesheetXML
	l1DFA[sLtBangOrQ][ecSQLStrongKw] = eStylesheetXML
	l1DFA[sLtBangOrQ][ecOther] = eHTMLMarkup

	// '..' -> '../' or '..\' (RelativePath)
	l1DFA[sDot1][ecDotColon] = sDot2
	l1DFA[sDot2][ecSlash] = eRelativePath

	// Value LHS (Num, ')', ']') -> '=', '>' (sRelGtPending), SQL connector ('1 OR', ') OR'), BQuote
	l1DFA[sValLHS][ecSpace] = sValSpace
	l1DFA[sValLHS][ecEq] = eSQLPred
	l1DFA[sValLHS][ecGt] = sRelGtPending
	l1DFA[sValLHS][ecSQLConnKw] = eSQLPred
	l1DFA[sValLHS][ecSQLStrongKw] = eSQLPredProj
	l1DFA[sValLHS][ecBQuote] = eTaggedCall

	l1DFA[sValSpace][ecSpace] = sValSpace
	l1DFA[sValSpace][ecEq] = eSQLPred
	l1DFA[sValSpace][ecGt] = sRelGtPending
	l1DFA[sValSpace][ecSQLConnKw] = eSQLPred
	l1DFA[sValSpace][ecSQLStrongKw] = eSQLPredProj

	// Quote -> '=', '>', ';', ')', SQL connector ('\' OR')
	l1DFA[sQuote][ecSpace] = sValSpace
	l1DFA[sQuote][ecEq] = eSQLPred
	l1DFA[sQuote][ecGt] = sRelGtPending
	l1DFA[sQuote][ecSemi] = sSemiQuote
	l1DFA[sQuote][ecRParen] = sValLHS
	l1DFA[sQuote][ecSQLConnKw] = eSQLPred
	l1DFA[sQuote][ecSQLStrongKw] = eSQLPredProj

	// Intermediate state sRelGtPending: valid LHS followed by '>' -> requires RHS operand or '='!
	l1DFA[sRelGtPending][ecSpace] = sRelGtPending
	l1DFA[sRelGtPending][ecEq] = eSQLPred
	l1DFA[sRelGtPending][ecNum] = eSQLPred
	l1DFA[sRelGtPending][ecSQuote] = eSQLPred
	l1DFA[sRelGtPending][ecDQuote] = eSQLPred
	l1DFA[sRelGtPending][ecLParen] = eSQLPred
	l1DFA[sRelGtPending][ecWord] = eSQLPred
	l1DFA[sRelGtPending][ecSQLStrongKw] = eSQLPredProj
	l1DFA[sRelGtPending][ecSQLFuncKw] = eSQLPred

	// Ordinary Word:
	// - Space transitions to sWordSpace where '(' does NOT light LampJSMemberCall ('Mozilla (Mac)', 'Time (PST)')!
	// - '.' / ':' transitions to sWordDotOrColon -> sMemberCallee -> '(' lights LampJSMemberCall!
	l1DFA[sWord][ecSpace] = sWordSpace
	l1DFA[sWord][ecDotColon] = sWordDotOrColon
	l1DFA[sWord][ecBQuote] = eTaggedCall
	l1DFA[sWord][ecGt] = sRelGtPending

	l1DFA[sWordSpace][ecSpace] = sWordSpace
	l1DFA[sWordSpace][ecLParen] = sIdle // Space before '(' = natural prose parenthetical, NOT a call!
	l1DFA[sWordSpace][ecGt] = sRelGtPending
	l1DFA[sWordSpace][ecSQLConnKw] = sProseSQLConn

	l1DFA[sWordDotOrColon][ecWord] = sMemberCallee
	l1DFA[sWordDotOrColon][ecJSSinkKw] = sMemberCallee
	l1DFA[sWordDotOrColon][ecSQLFuncKw] = sMemberCallee
	l1DFA[sWordDotOrColon][ecSQLConnKw] = sMemberCallee
	l1DFA[sWordDotOrColon][ecShellHeadKw] = sMemberCallee

	l1DFA[sMemberCallee][ecLParen] = eJSMemberCall
	l1DFA[sMemberCallee][ecDotColon] = sWordDotOrColon
	l1DFA[sMemberCallee][ecBQuote] = eTaggedCall

	// SQL function candidate ('sleep', 'if', 'char', 'benchmark', ...) -> ONLY lights LampSQLPredicate on '('!
	l1DFA[sSQLFuncCand][ecSpace] = sSQLFuncCand
	l1DFA[sSQLFuncCand][ecLParen] = eSQLFuncCall
	l1DFA[sSQLFuncCand][ecDotColon] = sWordDotOrColon

	// Strong SQL clause ('select', 'union', 'waitfor', 'rlike', 'regexp') -> lights when followed by clause body
	l1DFA[sSQLSelectCand][ecSpace] = sSQLSelectCand
	l1DFA[sSQLSelectCand][ecNum] = eSQLPredProj
	l1DFA[sSQLSelectCand][ecWord] = eSQLPredProj
	l1DFA[sSQLSelectCand][ecSQLStrongKw] = eSQLPredProj
	l1DFA[sSQLSelectCand][ecSQLConnKw] = eSQLPredProj
	l1DFA[sSQLSelectCand][ecSQLFuncKw] = eSQLPredProj
	l1DFA[sSQLSelectCand][ecJSSinkKw] = eSQLPredProj
	l1DFA[sSQLSelectCand][ecShellHeadKw] = eSQLPredProj
	l1DFA[sSQLSelectCand][ecLParen] = eSQLPredProj
	l1DFA[sSQLSelectCand][ecSQuote] = eSQLPredProj
	l1DFA[sSQLSelectCand][ecDQuote] = eSQLPredProj
	l1DFA[sSQLSelectCand][ecOther] = eSQLPredProj // 'SELECT *'

	// Intermediate state sProseSQLConn ('Word Space (or|and|where|from|is|like)'):
	// Plain English "Food Delivery or Pickup" stays DARK; lights on Num, Quote, '=', '<', '>', '(', SQL keyword!
	l1DFA[sProseSQLConn][ecSpace] = sProseSQLConn
	l1DFA[sProseSQLConn][ecNum] = eSQLPred
	l1DFA[sProseSQLConn][ecSQuote] = eSQLPred
	l1DFA[sProseSQLConn][ecDQuote] = eSQLPred
	l1DFA[sProseSQLConn][ecLParen] = eSQLPred
	l1DFA[sProseSQLConn][ecEq] = eSQLPred
	l1DFA[sProseSQLConn][ecLt] = eSQLPred
	l1DFA[sProseSQLConn][ecGt] = eSQLPred
	l1DFA[sProseSQLConn][ecSQLStrongKw] = eSQLPredProj
	l1DFA[sProseSQLConn][ecSQLConnKw] = eSQLPred // e.g. 'IS NULL', 'NOT NULL', 'OR NOT'
	l1DFA[sProseSQLConn][ecSQLFuncKw] = sSQLFuncCand

	// JS / Exec sink candidate ('alert', 'eval', 'system', ...) -> lights LampJSMemberCall on '(' or '`'
	l1DFA[sJSSinkCand][ecSpace] = sJSSinkCand
	l1DFA[sJSSinkCand][ecLParen] = eJSMemberCall
	l1DFA[sJSSinkCand][ecBQuote] = eTaggedCall
	l1DFA[sJSSinkCand][ecDotColon] = sWordDotOrColon

	// ';' or '|' / '&' -> shell command / quoted sequence
	l1DFA[sSemiOrPipe][ecSpace] = sSemiOrPipe
	l1DFA[sSemiOrPipe][ecShellHeadKw] = eShellSub
	l1DFA[sSemiOrPipe][ecJSSinkKw] = eShellSub
	l1DFA[sSemiOrPipe][ecSlash] = eShellSub
	l1DFA[sSemiOrPipe][ecSQuote] = sSemiQuote
	l1DFA[sSemiOrPipe][ecDQuote] = sSemiQuote
	l1DFA[sSemiQuote][ecOther] = eQuotedSeq
	l1DFA[sSemiQuote][ecHash] = eQuotedSeq
	l1DFA[sSemiQuote][ecEq] = eQuotedSeq

	// Backtick -> shell / tagged template
	l1DFA[sBQuote][ecWord] = eTaggedCall
	l1DFA[sBQuote][ecShellHeadKw] = eShellSub
	l1DFA[sBQuote][ecJSSinkKw] = eShellSub
	l1DFA[sBQuote][ecDollar] = eShellSub
	l1DFA[sBQuote][ecSlash] = eShellSub
}

func classifyFoldedWordEC(word []byte) uint8 {
	n := len(word)
	if n < 2 || n > 20 {
		return ecWord
	}
	c0 := word[0] | 0x20
	c1 := word[1] | 0x20

	// Prototype / classLoader pollution keywords
	switch n {
	case 5:
		if eqFoldASCII(word, "class") {
			return ecProtoKw
		}
	case 6:
		if string(word) == "Object" {
			return ecProtoKw
		}
	case 9:
		if string(word) == "__proto__" || string(word) == "prototype" {
			return ecProtoKw
		}
	case 11:
		if string(word) == "constructor" || eqFoldASCII(word, "classloader") {
			return ecProtoKw
		}
	}

	// GraphQL selection keywords
	if (n == 5 && string(word) == "query") ||
		(n == 8 && (string(word) == "mutation" || string(word) == "fragment")) ||
		(n == 12 && string(word) == "subscription") {
		return ecGraphQLKw
	}

	// HTML on* event handler
	if c0 == 'o' && c1 == 'n' && n >= 5 && n <= 18 && isKnownHTMLOnEventFold(word) {
		return ecShellHeadKw
	}

	switch n {
	case 2:
		if c0 == 'o' && c1 == 'r' || (c0 == 'i' && c1 == 's') {
			return ecSQLConnKw
		}
		if c0 == 'i' && c1 == 'f' {
			return ecSQLFuncKw
		}
		if (c0 == 'i' && c1 == 'd') || (c0 == 's' && c1 == 'h') || (c0 == 'n' && c1 == 'c') || (c0 == 'l' && c1 == 's') {
			return ecShellHeadKw
		}
	case 3:
		if eqFoldASCII(word, "and") || eqFoldASCII(word, "xor") || eqFoldASCII(word, "not") ||
			eqFoldASCII(word, "div") || eqFoldASCII(word, "mod") {
			return ecSQLConnKw
		}
		if eqFoldASCII(word, "chr") || eqFoldASCII(word, "ord") || eqFoldASCII(word, "hex") ||
			eqFoldASCII(word, "elt") || eqFoldASCII(word, "iif") || eqFoldASCII(word, "md5") {
			return ecSQLFuncKw
		}
		if eqFoldASCII(word, "cmd") || eqFoldASCII(word, "cat") || eqFoldASCII(word, "env") ||
			eqFoldASCII(word, "php") || eqFoldASCII(word, "awk") || eqFoldASCII(word, "sed") {
			return ecShellHeadKw
		}
	case 4:
		if eqFoldASCII(word, "from") || eqFoldASCII(word, "null") || eqFoldASCII(word, "like") ||
			eqFoldASCII(word, "case") || eqFoldASCII(word, "when") || eqFoldASCII(word, "into") {
			return ecSQLConnKw
		}
		if eqFoldASCII(word, "char") || eqFoldASCII(word, "cast") || eqFoldASCII(word, "user") {
			return ecSQLFuncKw
		}
		if eqFoldASCII(word, "eval") || eqFoldASCII(word, "exec") || eqFoldASCII(word, "atob") {
			return ecJSSinkKw
		}
		if eqFoldASCII(word, "bash") || eqFoldASCII(word, "curl") || eqFoldASCII(word, "wget") ||
			eqFoldASCII(word, "perl") || eqFoldASCII(word, "ruby") || eqFoldASCII(word, "ping") ||
			eqFoldASCII(word, "echo") {
			return ecShellHeadKw
		}
	case 5:
		if eqFoldASCII(word, "union") || eqFoldASCII(word, "rlike") {
			return ecSQLStrongKw
		}
		if eqFoldASCII(word, "where") || eqFoldASCII(word, "ilike") {
			return ecSQLConnKw
		}
		if eqFoldASCII(word, "sleep") || eqFoldASCII(word, "ascii") || eqFoldASCII(word, "unhex") ||
			eqFoldASCII(word, "count") {
			return ecSQLFuncKw
		}
		if eqFoldASCII(word, "alert") || eqFoldASCII(word, "popen") || eqFoldASCII(word, "fetch") {
			return ecJSSinkKw
		}
		if eqFoldASCII(word, "uname") || eqFoldASCII(word, "chmod") {
			return ecShellHeadKw
		}
	case 6:
		if eqFoldASCII(word, "select") || eqFoldASCII(word, "having") || eqFoldASCII(word, "regexp") {
			return ecSQLStrongKw
		}
		if eqFoldASCII(word, "concat") || eqFoldASCII(word, "substr") || eqFoldASCII(word, "nullif") {
			return ecSQLFuncKw
		}
		if eqFoldASCII(word, "prompt") || eqFoldASCII(word, "import") || eqFoldASCII(word, "system") ||
			eqFoldASCII(word, "assert") {
			return ecJSSinkKw
		}
		if eqFoldASCII(word, "entity") || eqFoldASCII(word, "public") ||
			eqFoldASCII(word, "whoami") || eqFoldASCII(word, "python") {
			return ecShellHeadKw
		}
	case 7:
		if eqFoldASCII(word, "waitfor") || eqFoldASCII(word, "declare") {
			return ecSQLStrongKw
		}
		if eqFoldASCII(word, "between") {
			return ecSQLConnKw
		}
		if eqFoldASCII(word, "convert") || eqFoldASCII(word, "version") {
			return ecSQLFuncKw
		}
		if eqFoldASCII(word, "confirm") || eqFoldASCII(word, "phpinfo") || eqFoldASCII(word, "require") {
			return ecJSSinkKw
		}
	case 8:
		if eqFoldASCII(word, "pg_sleep") || eqFoldASCII(word, "make_set") || eqFoldASCII(word, "coalesce") ||
			eqFoldASCII(word, "database") {
			return ecSQLFuncKw
		}
		if eqFoldASCII(word, "Function") || eqFoldASCII(word, "passthru") {
			return ecJSSinkKw
		}
		if eqFoldASCII(word, "nslookup") {
			return ecShellHeadKw
		}
	case 9:
		if eqFoldASCII(word, "benchmark") || eqFoldASCII(word, "substring") || eqFoldASCII(word, "updatexml") ||
			eqFoldASCII(word, "dbms_pipe") {
			return ecSQLFuncKw
		}
		if eqFoldASCII(word, "proc_open") {
			return ecJSSinkKw
		}
	case 10:
		if eqFoldASCII(word, "settimeout") || eqFoldASCII(word, "shell_exec") || eqFoldASCII(word, "execscript") {
			return ecJSSinkKw
		}
		if eqFoldASCII(word, "stylesheet") || eqFoldASCII(word, "powershell") {
			return ecShellHeadKw
		}
	case 11:
		if eqFoldASCII(word, "setinterval") {
			return ecJSSinkKw
		}
	case 12:
		if eqFoldASCII(word, "extractvalue") {
			return ecSQLFuncKw
		}
	}
	return ecWord
}

func isKnownHTMLOnEventFold(w []byte) bool {
	switch len(w) {
	case 5:
		return eqFoldASCII(w, "oncut") || eqFoldASCII(w, "onaux")
	case 6:
		return eqFoldASCII(w, "onload") || eqFoldASCII(w, "onblur") || eqFoldASCII(w, "oncopy") ||
			eqFoldASCII(w, "ondrag") || eqFoldASCII(w, "ondrop") || eqFoldASCII(w, "onplay") ||
			eqFoldASCII(w, "onshow")
	case 7:
		return eqFoldASCII(w, "onerror") || eqFoldASCII(w, "onclick") || eqFoldASCII(w, "onfocus") ||
			eqFoldASCII(w, "oninput") || eqFoldASCII(w, "onkeyup") || eqFoldASCII(w, "onpaste") ||
			eqFoldASCII(w, "onwheel") || eqFoldASCII(w, "onclose") || eqFoldASCII(w, "onended") ||
			eqFoldASCII(w, "onabort") || eqFoldASCII(w, "onreset")
	case 8:
		return eqFoldASCII(w, "onchange") || eqFoldASCII(w, "onsubmit") || eqFoldASCII(w, "ontoggle") ||
			eqFoldASCII(w, "onscroll") || eqFoldASCII(w, "onresize") || eqFoldASCII(w, "onselect") ||
			eqFoldASCII(w, "onsearch")
	default:
		return eqFoldASCII(w, "onmouseover") || eqFoldASCII(w, "onmouseenter") || eqFoldASCII(w, "onmouseleave") ||
			eqFoldASCII(w, "onmousedown") || eqFoldASCII(w, "onmouseup") || eqFoldASCII(w, "onmousemove") ||
			eqFoldASCII(w, "onmouseout") || eqFoldASCII(w, "onkeydown") || eqFoldASCII(w, "onkeypress") ||
			eqFoldASCII(w, "ondblclick") || eqFoldASCII(w, "onfocusin") || eqFoldASCII(w, "onfocusout") ||
			eqFoldASCII(w, "oncontextmenu") || eqFoldASCII(w, "onanimationstart") || eqFoldASCII(w, "onanimationend") ||
			eqFoldASCII(w, "ontransitionend") || eqFoldASCII(w, "onpointerover") || eqFoldASCII(w, "onpointerdown") ||
			eqFoldASCII(w, "onpointerenter") || eqFoldASCII(w, "onbeforetoggle") || eqFoldASCII(w, "oncontentvisibilityautostatechange")
	}
}

// utf8LogicalKind classifies decoded non-ASCII UTF-8 runes without false-igniting on CJK/natural text.
type utf8LogicalKind uint8

const (
	utf8NaturalWord   utf8LogicalKind = iota // CJK ideographs, Kana, Hangul, Latin/Arabic/etc. -> ecWord (0 lamps!)
	utf8NaturalSpace                         // NBSP, CJK natural spaces/punctuation -> ecSpace (0 lamps!)
	utf8ElideJoiner                          // ZWSP / BOM / soft-hyphen -> elided inline (reassembles SEL\u200BECT!)
	utf8FoldedASCII                          // Fullwidth U+FF01..U+FF5E, Unicode slash, Math Alnum -> folded ASCII byte!
	utf8ConfusableID                         // Cyrillic/Greek letter (checked for mixed-script homoglyph with ASCII!)
	utf8InvalidOrCtrl                        // Invalid/overlong UTF-8 -> evasion control lamp
)

func classifyAndFoldUTF8Rune(r rune, width int) (utf8LogicalKind, byte) {
	if r == utf8.RuneError && width == 1 {
		return utf8InvalidOrCtrl, 0
	}
	// Fullwidth ASCII compatibility block U+FF01..U+FF5E ('！'..'～' -> '!'..'~')
	if r >= 0xFF01 && r <= 0xFF5E {
		return utf8FoldedASCII, byte(r - 0xFEE0)
	}
	// Zero-width / invisible token-splitting evasion joiners
	if (r >= 0x200B && r <= 0x200F) || r == 0x2060 || r == 0xFEFF || r == 0x00AD || r == 0x034F {
		return utf8ElideJoiner, 0
	}
	// C1 control whitespace (e.g. U+0085 NEL in 1%c2%85OR%c2%851=1) and Unicode spaces
	if (r >= 0x0080 && r <= 0x009F) || r == 0x00A0 || r == 0x1680 ||
		(r >= 0x2000 && r <= 0x200A) || r == 0x2028 || r == 0x2029 || r == 0x202F || r == 0x205F || r == 0x3000 {
		if r >= 0x0080 && r <= 0x009F && r != 0x0085 {
			return utf8InvalidOrCtrl, 0
		}
		return utf8FoldedASCII, ' '
	}
	// Unicode division/fraction/set slashes used in path traversal
	if r == 0x2044 || r == 0x2215 || r == 0x29F8 || r == 0xFE68 {
		return utf8FoldedASCII, '/'
	}
	// Mathematical Alphanumeric Symbols (U+1D400..U+1D7FF) -> fold to ASCII letter/digit!
	if r >= 0x1D400 && r <= 0x1D7FF {
		if r >= 0x1D7CE {
			return utf8FoldedASCII, '0' + byte((r-0x1D7CE)%10)
		}
		off := int(r-0x1D400) % 52
		if off < 26 {
			return utf8FoldedASCII, 'A' + byte(off)
		}
		return utf8FoldedASCII, 'a' + byte(off-26)
	}
	// CJK general punctuation (。 ， 、 《 》 「 」 【 】 — …) -> natural separator (0 lamps!)
	if (r >= 0x3001 && r <= 0x303F) || (r >= 0x2010 && r <= 0x2027) || (r >= 0xFE10 && r <= 0xFE4F) {
		return utf8NaturalSpace, ' '
	}
	// Cyrillic (U+0400..U+052F) or Greek (U+0370..U+03FF): natural in pure Cyrillic/Greek words,
	// confusable ONLY if mixed with ASCII inside the same identifier!
	if (r >= 0x0370 && r <= 0x03FF) || (r >= 0x0400 && r <= 0x052F) {
		return utf8ConfusableID, 'a'
	}
	// Standard CJK Ideographs (U+4E00..U+9FFF, U+3400..U+4DBF, U+20000..U+2FA1F),
	// Kana (U+3040..U+30FF), Hangul (U+AC00..U+D7AF), Latin-1/Extended, Arabic, Devanagari, Emoji -> ecWord (0 lamps!)
	return utf8NaturalWord, 'a'
}

// decodeLogicalStep decodes 1..6 physical wire bytes into a single logical step.
func decodeLogicalStep(raw []byte, i int, mode morpheme.InputMode) (kind utf8LogicalKind, lb byte, next int, escaped, wideFolded bool) {
	b := raw[i]
	n := len(raw)
	if (mode == morpheme.ModeQuery || mode == morpheme.ModeForm || mode == morpheme.ModePayload) && b == '%' && i+2 < n {
		h, l := unhex(raw[i+1]), unhex(raw[i+2])
		if h >= 0 && l >= 0 {
			dec := byte(h<<4 | l)
			if dec < 0x80 {
				return utf8FoldedASCII, dec, i + 3, true, false
			}
			// Reassemble up to 4 percent-encoded UTF-8 bytes (e.g. %EF%BC%87 fullwidth quote or %E4%B8%AD CJK!)
			var ubuf [4]byte
			ubuf[0] = dec
			ulen := 1
			pos := i + 3
			for ulen < 4 && pos+2 < n && raw[pos] == '%' {
				h2, l2 := unhex(raw[pos+1]), unhex(raw[pos+2])
				if h2 < 0 || l2 < 0 {
					break
				}
				d2 := byte(h2<<4 | l2)
				if d2 < 0x80 || d2 >= 0xC0 {
					break
				}
				ubuf[ulen] = d2
				ulen++
				pos += 3
				if utf8.FullRune(ubuf[:ulen]) {
					break
				}
			}
			r, rw := utf8.DecodeRune(ubuf[:ulen])
			uk, fb := classifyAndFoldUTF8Rune(r, rw)
			consumed := i + 3*rw
			if rw <= 1 && !utf8.FullRune(ubuf[:1]) {
				uk = utf8InvalidOrCtrl
				consumed = i + 3
			}
			return uk, fb, consumed, true, uk == utf8FoldedASCII && r >= 0xFF01
		}
	}
	if (mode == morpheme.ModeQuery || mode == morpheme.ModeForm) && b == '+' {
		return utf8FoldedASCII, ' ', i + 1, true, false
	}
	if (mode == morpheme.ModeJSON || mode == morpheme.ModePayload) && b == '\\' && i+1 < n {
		switch raw[i+1] {
		case '"', '\\', '/':
			return utf8FoldedASCII, raw[i+1], i + 2, true, false
		case 'n':
			return utf8FoldedASCII, '\n', i + 2, true, false
		case 'r':
			return utf8FoldedASCII, '\r', i + 2, true, false
		case 't':
			return utf8FoldedASCII, '\t', i + 2, true, false
		case 'b':
			return utf8FoldedASCII, '\b', i + 2, true, false
		case 'f':
			return utf8FoldedASCII, '\f', i + 2, true, false
		case 'u':
			if i+5 < n {
				h0, h1, h2, h3 := unhex(raw[i+2]), unhex(raw[i+3]), unhex(raw[i+4]), unhex(raw[i+5])
				if h0 >= 0 && h1 >= 0 && h2 >= 0 && h3 >= 0 {
					cp := rune(h0<<12 | h1<<8 | h2<<4 | h3)
					if cp >= 0xD800 && cp <= 0xDBFF && i+11 < n && raw[i+6] == '\\' && raw[i+7] == 'u' {
						l0, l1, l2, l3 := unhex(raw[i+8]), unhex(raw[i+9]), unhex(raw[i+10]), unhex(raw[i+11])
						if l0 >= 0 && l1 >= 0 && l2 >= 0 && l3 >= 0 {
							lo := rune(l0<<12 | l1<<8 | l2<<4 | l3)
							if lo >= 0xDC00 && lo <= 0xDFFF {
								full := 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00)
								uk, fb := classifyAndFoldUTF8Rune(full, 4)
								return uk, fb, i + 12, true, uk == utf8FoldedASCII && full >= 0xFF01
							}
						}
					}
					if cp < 0x80 {
						return utf8FoldedASCII, byte(cp), i + 6, true, false
					}
					uk, fb := classifyAndFoldUTF8Rune(cp, 2)
					return uk, fb, i + 6, true, uk == utf8FoldedASCII && cp >= 0xFF01
				}
			}
		}
	}
	if b == '&' && i+3 < n {
		if i+4 <= n && eqFoldASCII(raw[i:i+4], "&lt;") {
			return utf8FoldedASCII, '<', i + 4, true, false
		}
		if i+4 <= n && eqFoldASCII(raw[i:i+4], "&gt;") {
			return utf8FoldedASCII, '>', i + 4, true, false
		}
		if i+6 <= n && eqFoldASCII(raw[i:i+6], "&quot;") {
			return utf8FoldedASCII, '"', i + 6, true, false
		}
		if i+6 <= n && eqFoldASCII(raw[i:i+6], "&apos;") {
			return utf8FoldedASCII, '\'', i + 6, true, false
		}
	}
	if b < 0x80 {
		return utf8FoldedASCII, b, i + 1, false, false
	}
	r, rw := utf8.DecodeRune(raw[i:])
	uk, fb := classifyAndFoldUTF8Rune(r, rw)
	return uk, fb, i + rw, false, uk == utf8FoldedASCII && r >= 0xFF01
}

// IgniteL1PureASCIIFast executes the L1 Micro-DFA directly over an already-decoded
// pure ASCII buffer (plain raw or C99 sc.NormBytes()), avoiding all secondary
// URL/JSON/HTML/UTF-8 decoding branches on the HTTP hot path.
func IgniteL1PureASCIIFast(buf []byte) LampMask {
	n := len(buf)
	if n == 0 {
		return 0
	}
	var lit uint32
	state := sIdle
	var prevLB byte
	openTagDepth := 0
	bareCallDepth := -1
	inURLQueryEq := false
	seenQMark := false
	firstTrimLB := byte(0)
	lastTrimLB := byte(0)
	sawJSONQuote := false
	sawJSONColon := false
	sawJSONComma := false
	bracketDepth := 0
	maxBracketDepth := 0
	sawSemi := false
	sawQuote := false
	sawAmpOrSemiAfterEq := false
	sawFirstEq := false
	prevIsWord := false
	prevWordWasShell := false
	var lastWordHash uint32
	var eqKeyHashes [16]uint32
	eqKeyCount := 0
	minusCount := 0
	filterMinusCount := 0
	spaceRuns := 0
	wordRuns := 0
	sawDottedWord := false

	i := 0
	for i < n {
		lb := buf[i]
		if lb > ' ' {
			if firstTrimLB == 0 {
				firstTrimLB = lb
			}
			lastTrimLB = lb
		}
		if lb == '?' {
			seenQMark = true
			inURLQueryEq = false
		} else if lb == '&' && seenQMark {
			inURLQueryEq = false
		} else if lb == '=' && seenQMark && !inURLQueryEq {
			inURLQueryEq = true
		} else if inURLQueryEq && (lb == '/' || lb == '\\') {
			lit |= uint32(LampBit(LampServiceURL))
			inURLQueryEq = false
		}

		switch lb {
		case '=':
			if prevLB == ']' {
				lit |= uint32(LampBit(LampNoSQLOp))
			}
			if prevIsWord {
				dupKey := eqKeyCount >= len(eqKeyHashes)
				for k := 0; k < eqKeyCount && !dupKey; k++ {
					if eqKeyHashes[k] == lastWordHash {
						dupKey = true
					}
				}
				if dupKey {
					if sawAmpOrSemiAfterEq {
						lit |= uint32(LampBit(LampNoSQLOp))
					}
				} else {
					eqKeyHashes[eqKeyCount] = lastWordHash
					eqKeyCount++
				}
			}
			if !sawFirstEq {
				sawFirstEq = true
			}
		case '&':
			if sawFirstEq {
				sawAmpOrSemiAfterEq = true
			}
		case ';':
			sawSemi = true
			if sawFirstEq {
				sawAmpOrSemiAfterEq = true
			}
		case '-':
			minusCount++
			nextIsAlnum := i+1 < n && ((buf[i+1] >= 'a' && buf[i+1] <= 'z') || (buf[i+1] >= 'A' && buf[i+1] <= 'Z') || (buf[i+1] >= '0' && buf[i+1] <= '9') || buf[i+1] == '_')
			if !((prevIsWord || prevLB == '0') && nextIsAlnum) {
				filterMinusCount++
			}
			if prevLB == ' ' && wordRuns >= 1 && (spaceRuns <= 2 || prevWordWasShell || sawSemi) {
				nextNonSpace := i+1 < n && buf[i+1] != ' ' && buf[i+1] != '\t' && buf[i+1] != '\r' && buf[i+1] != '\n'
				if prevWordWasShell || nextNonSpace {
					lit |= uint32(LampBit(LampShellDispatch))
				}
			}
		case '#':
			if prevLB == ' ' && (wordRuns >= 2 || (wordRuns >= 1 && spaceRuns >= 2)) {
				lit |= uint32(LampBit(LampShellDispatch))
			}
		case '/':
			if prevLB == ' ' && wordRuns >= 1 && ((firstTrimLB|0x20) == 'c' || prevWordWasShell || sawSemi || spaceRuns == 1) {
				lit |= uint32(LampBit(LampShellDispatch))
			}
		case '"':
			sawQuote = true
			sawJSONQuote = true
			if bareCallDepth >= 0 {
				lit |= uint32(LampBit(LampJSMemberCall))
				if sawSemi {
					lit |= uint32(LampBit(LampShellDispatch) | LampBit(LampSQLPredicate))
				}
			}
		case '\'':
			sawQuote = true
			if bareCallDepth >= 0 {
				lit |= uint32(LampBit(LampJSMemberCall) | LampBit(LampSQLPredicate))
				if sawSemi {
					lit |= uint32(LampBit(LampShellDispatch))
				}
			}
		case ':':
			sawJSONColon = true
		case ',':
			sawJSONComma = true
		case '<':
			if i+1 < n && ((buf[i+1] >= 'a' && buf[i+1] <= 'z') || (buf[i+1] >= 'A' && buf[i+1] <= 'Z') || buf[i+1] == '/') {
				openTagDepth++
			}
		case '(':
			if prevLB == '-' || prevLB == ';' {
				lit |= uint32(LampBit(LampSQLPredicate))
			}
			wasBareWord := (state == sWord || state == sJSSinkCand)
			bracketDepth++
			if bracketDepth > maxBracketDepth {
				maxBracketDepth = bracketDepth
			}
			if wasBareWord && bareCallDepth < 0 {
				bareCallDepth = bracketDepth
				if sawSemi {
					lit |= uint32(LampBit(LampShellDispatch) | LampBit(LampSQLPredicate))
				}
			} else if bareCallDepth >= 0 {
				lit |= uint32(LampBit(LampJSMemberCall))
			}
		case '[', '{':
			bracketDepth++
			if bracketDepth > maxBracketDepth {
				maxBracketDepth = bracketDepth
			}
		case ')':
			if bareCallDepth == bracketDepth {
				bareCallDepth = -1
			}
			if bracketDepth > 0 {
				bracketDepth--
			}
		case ']', '}':
			if bracketDepth > 0 {
				bracketDepth--
			}
		}

		// Pair-sensitive 2-char operator disambiguation
		if (prevLB == '/' && lb == '*') || (prevLB == '*' && lb == '/') ||
			(prevLB == '-' && lb == '-') || (prevLB == '!' && lb == '=') ||
			(prevLB == '|' && lb == '|') || (prevLB == '&' && lb == '&') ||
			(prevLB == '\'' && lb == ')') || (prevLB == '"' && lb == ')') {
			lit |= uint32(LampBit(LampSQLPredicate))
		}
		if prevLB == '!' && (lb == '!' || lb == '<') {
			lit |= uint32(LampBit(LampTaggedCall))
		}
		if prevLB == '.' && lb == '.' && i+1 < n && (buf[i+1] == '/' || buf[i+1] == '\\') {
			lit |= uint32(LampBit(LampRelativePath))
		}

		// Arrow '->' / '=>' and HTML '<tag ...>' close '>' disambiguation: NEVER light LampSQLPredicate!
		if lb == '>' && (prevLB == '-' || prevLB == '=' || openTagDepth > 0) {
			if openTagDepth > 0 && prevLB != '-' && prevLB != '=' {
				openTagDepth--
			}
			state = sIdle
			prevLB = lb
			prevIsWord = false
			prevWordWasShell = false
			i++
			continue
		}

		ec := l1ASCIIEC[lb]
		switch ec {
		case ecSpace:
			spaceRuns++
			i++
			for i < n && (buf[i] == ' ' || buf[i] == '\t') {
				i++
			}
			if sawDottedWord {
				lit |= uint32(LampBit(LampShellDispatch))
			}
			state = l1DFA[state][ecSpace]
			lit |= l1Emit[state]
			prevLB = ' '
			prevIsWord = false

		case ecNum:
			i++
			for i < n && buf[i] >= '0' && buf[i] <= '9' {
				lastTrimLB = buf[i]
				i++
			}
			state = l1DFA[state][ecNum]
			lit |= l1Emit[state]
			prevLB = '0'
			prevIsWord = false
			prevWordWasShell = false

		case ecWord:
			wordRuns++
			if state == sWordDotOrColon {
				sawDottedWord = true
			}
			wStart := i
			wHash := uint32(2166136261)
			wHash = (wHash ^ uint32(buf[i])) * 16777619
			i++
			for i < n {
				c := buf[i]
				if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || (c >= '0' && c <= '9')) {
					break
				}
				wHash = (wHash ^ uint32(c)) * 16777619
				lastTrimLB = c
				i++
			}
			sub := buf[wStart:i]
			wec := classifyFoldedWordEC(sub)
			if wec == ecShellHeadKw && i < n && (sub[0]|0x20) == 'o' && (sub[1]|0x20) == 'n' &&
				(buf[i] == '=' || buf[i] == ' ' || buf[i] == '\t') {
				lit |= uint32(LampBit(LampHTMLMarkup))
			}
			state = l1DFA[state][wec]
			lit |= l1Emit[state]
			prevLB = sub[len(sub)-1]
			lastWordHash = wHash
			prevIsWord = true
			prevWordWasShell = wec == ecShellHeadKw || wec == ecJSSinkKw

		default:
			i++
			state = l1DFA[state][ec]
			lit |= l1Emit[state]
			prevLB = lb
			prevIsWord = false
			prevWordWasShell = false
		}
	}

	if (firstTrimLB == '\'' || firstTrimLB == '"') && (lastTrimLB == '-' || lastTrimLB == '#' || sawSemi) {
		lit |= uint32(LampBit(LampQuotedSeq) | LampBit(LampSQLPredicate))
	} else if sawQuote && sawSemi && minusCount >= 1 {
		lit |= uint32(LampBit(LampQuotedSeq))
		if filterMinusCount >= 1 {
			lit |= uint32(LampBit(LampSQLPredicate))
		}
	}
	if sawDottedWord && spaceRuns >= 1 {
		lit |= uint32(LampBit(LampShellDispatch))
	}
	if filterMinusCount >= 2 && spaceRuns >= 2 && wordRuns >= 1 {
		lit |= uint32(LampBit(LampSQLPredicate))
	}
	if firstTrimLB == '{' && lastTrimLB == '}' && sawJSONQuote && sawJSONColon && sawJSONComma {
		lit |= uint32(LampBit(LampJSONMembers))
	}
	if maxBracketDepth >= morpheme.MaxExprStackDepth {
		lit |= uint32(LampBit(LampBracketOverflow))
	}
	return LampMask(lit)
}

// IgniteL1MicroDFA scans raw using inline logical unescaping, UTF-8 multi-byte
// intermediate folding (0 lamps on CJK prose; exact folding on U+FF01..U+FF5E fullwidth,
// C1 NEL, ZWSP, Unicode slashes, and mixed-script homoglyphs), and Word/Num/Space role folding.
// When hitsOut != nil (diagnostic mode), it records exact wire-offset ignition witnesses.
func IgniteL1MicroDFA(raw []byte, mode morpheme.InputMode, hitsOut *[]IslandLampHit) LampMask {
	n := len(raw)
	if n == 0 {
		return 0
	}
	var lit uint32
	state := sIdle
	var wordBuf [24]byte
	var prevLB byte
	openTagDepth := 0
	bareCallDepth := -1
	inURLQueryEq := false
	seenQMark := false
	firstTrimLB := byte(0)
	lastTrimLB := byte(0)
	sawJSONQuote := false
	sawJSONColon := false
	sawJSONComma := false
	sawWideQuote := false
	bracketDepth := 0
	maxBracketDepth := 0
	sawSemi := false
	sawQuote := false
	sawAmpOrSemiAfterEq := false
	sawFirstEq := false
	prevIsWord := false
	prevWordWasShell := false
	var lastWordHash uint32
	var eqKeyHashes [16]uint32
	eqKeyCount := 0
	minusCount := 0
	filterMinusCount := 0
	spaceRuns := 0
	wordRuns := 0
	sawDottedWord := false

	recordEmit := func(em uint32, wStart, wEnd int, logicalEx string) {
		newBits := em &^ lit
		lit |= em
		if hitsOut != nil && newBits != 0 {
			if wStart < 0 {
				wStart = 0
			}
			if wEnd > n {
				wEnd = n
			}
			rawEx := string(raw[wStart:min(n, max(wEnd, min(n, wStart+16)))])
			for id := LampID(0); id < NumIslandLamps; id++ {
				if newBits&(1<<uint(id)) != 0 {
					*hitsOut = append(*hitsOut, IslandLampHit{
						Lamp:           id.String(),
						LampID:         id,
						WireSpan:       [2]int{wStart, wEnd},
						RawExcerpt:     rawEx,
						LogicalExcerpt: logicalEx,
					})
				}
			}
		}
	}

	step := func(ec uint8, wStart, wEnd int, logicalEx string) {
		state = l1DFA[state][ec]
		if em := l1Emit[state]; em != 0 {
			recordEmit(em, wStart, wEnd, logicalEx)
		}
	}

	i := 0
	for i < n {
		tokStart := i
		uk, lb, next, esc, wideFold := decodeLogicalStep(raw, i, mode)
		i = next

		switch uk {
		case utf8ElideJoiner:
			continue
		case utf8InvalidOrCtrl:
			recordEmit(uint32(LampBit(LampCtrlDelimPred)|LampBit(LampSQLPredicate)), tokStart, i, "<invalid-utf8-ctrl>")
			prevLB = 0
			prevIsWord = false
			prevWordWasShell = false
			continue
		case utf8NaturalSpace:
			step(ecSpace, tokStart, i, " ")
			prevLB = ' '
			prevIsWord = false
			continue
		case utf8NaturalWord, utf8ConfusableID:
			// Consume contiguous natural / multilingual / ASCII word run; detect mixed ASCII + Cyrillic/Greek homoglyph!
			sawASCII := false
			sawConfusable := (uk == utf8ConfusableID)
			for i < n {
				uk2, lb2, next2, _, _ := decodeLogicalStep(raw, i, mode)
				if uk2 == utf8ElideJoiner {
					i = next2
					continue
				}
				if uk2 == utf8NaturalWord || uk2 == utf8ConfusableID {
					if uk2 == utf8ConfusableID {
						sawConfusable = true
					}
					i = next2
					continue
				}
				if uk2 == utf8FoldedASCII && ((lb2 >= 'a' && lb2 <= 'z') || (lb2 >= 'A' && lb2 <= 'Z') || lb2 == '_' || (lb2 >= '0' && lb2 <= '9')) {
					sawASCII = true
					i = next2
					continue
				}
				break
			}
			if sawASCII && sawConfusable {
				recordEmit(uint32(LampBit(LampMemberWrite)|LampBit(LampJSONMembers)), tokStart, i, "<mixed-script-homoglyph>")
			}
			step(ecWord, tokStart, i, "<Word>")
			prevLB = 'a'
			prevIsWord = false
			prevWordWasShell = false
			continue
		}

		// uk == utf8FoldedASCII (either native ASCII, decoded %XX / \uXXXX / HTML entity, or folded fullwidth U+FF01..U+FF5E!)
		if wideFold && (lb == '\'' || lb == '"' || lb == ';') {
			sawWideQuote = true
		}
		if lb > ' ' {
			if firstTrimLB == 0 {
				firstTrimLB = lb
			}
			lastTrimLB = lb
		}

		if lb == '?' {
			seenQMark = true
			inURLQueryEq = false
		} else if lb == '&' && seenQMark {
			inURLQueryEq = false
		} else if lb == '=' && seenQMark && !inURLQueryEq {
			inURLQueryEq = true
		} else if inURLQueryEq && (lb == '/' || lb == '\\' || (lb == '%' && esc)) {
			recordEmit(uint32(LampBit(LampServiceURL)), tokStart, i, "route_target_slash")
			inURLQueryEq = false
		}

		switch lb {
		case '=':
			if prevLB == ']' {
				recordEmit(uint32(LampBit(LampNoSQLOp)), max(0, tokStart-1), i, "]=")
			}
			if prevIsWord {
				dupKey := eqKeyCount >= len(eqKeyHashes)
				for k := 0; k < eqKeyCount && !dupKey; k++ {
					if eqKeyHashes[k] == lastWordHash {
						dupKey = true
					}
				}
				if dupKey {
					if sawAmpOrSemiAfterEq {
						recordEmit(uint32(LampBit(LampNoSQLOp)), tokStart, i, "&k=")
					}
				} else {
					eqKeyHashes[eqKeyCount] = lastWordHash
					eqKeyCount++
				}
			}
			if !sawFirstEq {
				sawFirstEq = true
			}
		case '&':
			if sawFirstEq {
				sawAmpOrSemiAfterEq = true
			}
		case ';':
			sawSemi = true
			if sawFirstEq {
				sawAmpOrSemiAfterEq = true
			}
		case '-':
			minusCount++
			nextIsAlnum := false
			nextNonSpace := false
			if i < n {
				uk2, lb2, _, _, _ := decodeLogicalStep(raw, i, mode)
				nextNonSpace = uk2 != utf8NaturalSpace && !(uk2 == utf8FoldedASCII && (lb2 == ' ' || lb2 == '\t' || lb2 == '\r' || lb2 == '\n'))
				nextIsAlnum = uk2 == utf8FoldedASCII && ((lb2 >= 'a' && lb2 <= 'z') || (lb2 >= 'A' && lb2 <= 'Z') || (lb2 >= '0' && lb2 <= '9') || lb2 == '_')
			}
			if !((prevIsWord || prevLB == '0') && nextIsAlnum) {
				filterMinusCount++
			}
			if prevLB == ' ' && wordRuns >= 1 && (spaceRuns <= 2 || prevWordWasShell || sawSemi) {
				if prevWordWasShell || nextNonSpace {
					recordEmit(uint32(LampBit(LampShellDispatch)), tokStart, i, " -")
				}
			}
		case '#':
			if prevLB == ' ' && (wordRuns >= 2 || (wordRuns >= 1 && spaceRuns >= 2)) {
				recordEmit(uint32(LampBit(LampShellDispatch)), tokStart, i, " #")
			}
		case '/':
			if prevLB == ' ' && wordRuns >= 1 && ((firstTrimLB|0x20) == 'c' || prevWordWasShell || sawSemi || spaceRuns == 1) {
				recordEmit(uint32(LampBit(LampShellDispatch)), tokStart, i, " /")
			}
		case '"':
			sawQuote = true
			sawJSONQuote = true
			if bareCallDepth >= 0 {
				em := uint32(LampBit(LampJSMemberCall))
				if sawSemi {
					em |= uint32(LampBit(LampShellDispatch) | LampBit(LampSQLPredicate))
				}
				recordEmit(em, tokStart, i, `call("...")`)
			}
		case '\'':
			sawQuote = true
			if bareCallDepth >= 0 {
				em := uint32(LampBit(LampJSMemberCall) | LampBit(LampSQLPredicate))
				if sawSemi {
					em |= uint32(LampBit(LampShellDispatch))
				}
				recordEmit(em, tokStart, i, `call('...')`)
			}
		case ':':
			sawJSONColon = true
		case ',':
			sawJSONComma = true
		case '<':
			if i < n {
				uk2, lb2, _, _, _ := decodeLogicalStep(raw, i, mode)
				if uk2 == utf8FoldedASCII && ((lb2 >= 'a' && lb2 <= 'z') || (lb2 >= 'A' && lb2 <= 'Z') || lb2 == '/') {
					openTagDepth++
				}
			}
		case '(':
			if prevLB == '-' || prevLB == ';' {
				recordEmit(uint32(LampBit(LampSQLPredicate)), max(0, tokStart-1), i, "-(")
			}
			wasBareWord := (state == sWord || state == sJSSinkCand)
			bracketDepth++
			if bracketDepth > maxBracketDepth {
				maxBracketDepth = bracketDepth
			}
			if wasBareWord && bareCallDepth < 0 {
				bareCallDepth = bracketDepth
				if sawSemi {
					recordEmit(uint32(LampBit(LampShellDispatch)|LampBit(LampSQLPredicate)), tokStart, i, ";call(")
				}
			} else if bareCallDepth >= 0 {
				recordEmit(uint32(LampBit(LampJSMemberCall)), tokStart, i, "nested_call(")
			}
		case '[', '{':
			bracketDepth++
			if bracketDepth > maxBracketDepth {
				maxBracketDepth = bracketDepth
			}
		case ')':
			if bareCallDepth == bracketDepth {
				bareCallDepth = -1
			}
			if bracketDepth > 0 {
				bracketDepth--
			}
		case ']', '}':
			if bracketDepth > 0 {
				bracketDepth--
			}
		}

		if (prevLB == '/' && lb == '*') || (prevLB == '*' && lb == '/') ||
			(prevLB == '-' && lb == '-') || (prevLB == '!' && lb == '=') ||
			(prevLB == '|' && lb == '|') || (prevLB == '&' && lb == '&') ||
			(prevLB == '\'' && lb == ')') || (prevLB == '"' && lb == ')') {
			var ex string
			if hitsOut != nil {
				ex = string([]byte{prevLB, lb})
			}
			recordEmit(uint32(LampBit(LampSQLPredicate)), max(0, tokStart-1), i, ex)
		}
		if prevLB == '.' && lb == '/' && state == sDot2 {
			recordEmit(uint32(LampBit(LampRelativePath)), max(0, tokStart-2), i, "../")
		}
		if prevLB == '!' && (lb == '!' || lb == '<') {
			recordEmit(uint32(LampBit(LampTaggedCall)), max(0, tokStart-1), i, "!!")
		}

		// Arrow '->' / '=>' and HTML '<tag ...>' close '>' disambiguation
		if lb == '>' && (prevLB == '-' || prevLB == '=' || openTagDepth > 0) {
			if openTagDepth > 0 && prevLB != '-' && prevLB != '=' {
				openTagDepth--
			}
			state = sIdle
			prevLB = lb
			prevIsWord = false
			prevWordWasShell = false
			continue
		}

		ec := l1ASCIIEC[lb]
		switch ec {
		case ecSpace:
			spaceRuns++
			for i < n {
				uk2, lb2, next2, _, _ := decodeLogicalStep(raw, i, mode)
				if uk2 == utf8ElideJoiner {
					i = next2
					continue
				}
				if (uk2 == utf8FoldedASCII && (lb2 == ' ' || lb2 == '\t')) || uk2 == utf8NaturalSpace {
					i = next2
					continue
				}
				break
			}
			if sawDottedWord {
				recordEmit(uint32(LampBit(LampShellDispatch)), tokStart, i, "qualified_word ")
			}
			step(ecSpace, tokStart, i, " ")
			prevLB = ' '
			prevIsWord = false

		case ecNum:
			for i < n {
				uk2, lb2, next2, _, _ := decodeLogicalStep(raw, i, mode)
				if uk2 == utf8ElideJoiner {
					i = next2
					continue
				}
				if uk2 != utf8FoldedASCII || lb2 < '0' || lb2 > '9' {
					break
				}
				lastTrimLB = lb2
				i = next2
			}
			step(ecNum, tokStart, i, "<Num>")
			prevLB = '0'
			prevIsWord = false
			prevWordWasShell = false

		case ecWord:
			wordRuns++
			if state == sWordDotOrColon {
				sawDottedWord = true
			}
			wordBuf[0] = lb
			wHash := uint32(2166136261)
			wHash = (wHash ^ uint32(lb)) * 16777619
			wLen := 1
			sawConfusable := false
			for i < n {
				uk2, lb2, next2, _, _ := decodeLogicalStep(raw, i, mode)
				if uk2 == utf8ElideJoiner {
					i = next2
					continue
				}
				if uk2 == utf8ConfusableID {
					sawConfusable = true
					wLen++
					i = next2
					continue
				}
				if uk2 != utf8FoldedASCII || !((lb2 >= 'a' && lb2 <= 'z') || (lb2 >= 'A' && lb2 <= 'Z') || lb2 == '_' || (lb2 >= '0' && lb2 <= '9')) {
					break
				}
				wHash = (wHash ^ uint32(lb2)) * 16777619
				if wLen < len(wordBuf) {
					wordBuf[wLen] = lb2
				}
				wLen++
				lastTrimLB = lb2
				i = next2
			}
			if sawConfusable {
				recordEmit(uint32(LampBit(LampMemberWrite)|LampBit(LampJSONMembers)), tokStart, i, "<mixed-script-homoglyph>")
				step(ecWord, tokStart, i, "<HomoglyphWord>")
				prevLB = 'a'
				prevIsWord = false
				prevWordWasShell = false
				continue
			}
			sub := wordBuf[:min(wLen, len(wordBuf))]
			wec := ecWord
			if wLen <= len(wordBuf) {
				wec = classifyFoldedWordEC(sub)
			}
			if wec == ecShellHeadKw && i < n {
				ukNext, lbNext, nextAfterEq, _, _ := decodeLogicalStep(raw, i, mode)
				if ukNext == utf8FoldedASCII && (sub[0]|0x20) == 'o' && (sub[1]|0x20) == 'n' &&
					(lbNext == '=' || lbNext == ' ' || lbNext == '\t') {
					var ex string
					if hitsOut != nil {
						ex = string(sub) + "="
					}
					recordEmit(uint32(LampBit(LampHTMLMarkup)), tokStart, nextAfterEq, ex)
				}
			}
			var wordEx string
			if hitsOut != nil {
				wordEx = string(sub)
			}
			step(wec, tokStart, i, wordEx)
			prevLB = sub[len(sub)-1]
			lastWordHash = wHash
			prevIsWord = true
			prevWordWasShell = wec == ecShellHeadKw || wec == ecJSSinkKw

		default:
			var ex string
			if hitsOut != nil {
				ex = string([]byte{lb})
			}
			step(ec, tokStart, i, ex)
			prevLB = lb
			prevIsWord = false
			prevWordWasShell = false
		}
	}

	if (sawWideQuote || firstTrimLB == '\'' || firstTrimLB == '"') && (lastTrimLB == '-' || lastTrimLB == '#' || sawSemi || sawJSONColon) {
		recordEmit(uint32(LampBit(LampQuotedSeq)|LampBit(LampSQLPredicate)), 0, n, "<quoted-sequence-operand>")
	} else if sawQuote && sawSemi && minusCount >= 1 {
		em := uint32(LampBit(LampQuotedSeq))
		if filterMinusCount >= 1 {
			em |= uint32(LampBit(LampSQLPredicate))
		}
		recordEmit(em, 0, n, "<quoted-sequence-operand>")
	}
	if sawDottedWord && spaceRuns >= 1 {
		recordEmit(uint32(LampBit(LampShellDispatch)), 0, n, "<qualified-word-app>")
	}
	if filterMinusCount >= 2 && spaceRuns >= 2 && wordRuns >= 1 {
		recordEmit(uint32(LampBit(LampSQLPredicate)), 0, n, "<scalar-filter>")
	}
	if firstTrimLB == '{' && lastTrimLB == '}' && sawJSONQuote && sawJSONColon && sawJSONComma {
		recordEmit(uint32(LampBit(LampJSONMembers)), 0, n, "{...members...}")
	}
	if maxBracketDepth >= morpheme.MaxExprStackDepth {
		recordEmit(uint32(LampBit(LampBracketOverflow)), 0, n, "depth>=16")
	}
	return LampMask(lit)
}

// ============================================================================
// L2 Zero-Workspace Dedicated Micro-Scanners (JSON Duplicate Keys & Static GraphQL)
// ============================================================================

func checkJSONDuplicateKeysL2(view []byte) bool {
	return checkJSONDuplicateKeysModeL2(view, false)
}

func checkJSONDuplicateKeysModeL2(view []byte, jsonLayoutEsc bool) bool {
	ok, _ := checkJSONDuplicateKeysAndDepthL2(view, jsonLayoutEsc)
	return ok
}

func checkJSONDuplicateKeysAndDepthL2(view []byte, jsonLayoutEsc bool) (bool, bool) {
	n := len(view)
	if n < 2 || n > 262144 {
		return false, false
	}
	s, e := 0, n
	for s < e && (view[s] == ' ' || view[s] == '\t' || view[s] == '\r' || view[s] == '\n') {
		s++
	}
	for e > s && (view[e-1] == ' ' || view[e-1] == '\t' || view[e-1] == '\r' || view[e-1] == '\n') {
		e--
	}
	if e-s < 2 || !((view[s] == '{' && view[e-1] == '}') || (view[s] == '[' && view[e-1] == ']')) {
		return false, false
	}

	var scopeStack [morpheme.MaxExprStackDepth]uint32
	var seenSmall [64]uint64
	var seenBig *[2048]uint64
	seenCount := 0
	punctCount := 0
	nextScopeID := uint32(1)
	depth := 0
	maxDepth := 0
	expectKey := false

	for i := s; i < e; i++ {
		c := view[i]
		if c >= 0x80 {
			return false, false
		}
		if jsonLayoutEsc {
			if c == '"' {
				return false, false
			}
			if c == '\\' {
				if i+1 >= e {
					return false, false
				}
				nx := view[i+1]
				if nx == 'n' || nx == 'r' || nx == 't' {
					i++
					continue
				}
				if nx != '"' {
					return false, false
				}
				i++
				c = '"'
			}
		}
		switch c {
		case ' ', '\t', '\r', '\n':
			continue
		case '{':
			punctCount++
			if depth >= morpheme.MaxExprStackDepth || punctCount > 65536 || nextScopeID >= 0xfffff {
				return false, false
			}
			scopeStack[depth] = nextScopeID
			nextScopeID++
			depth++
			if depth > maxDepth {
				maxDepth = depth
			}
			expectKey = true
		case '}':
			if depth <= 0 {
				return false, false
			}
			depth--
			expectKey = false
		case '[':
			punctCount++
			if depth >= morpheme.MaxExprStackDepth || punctCount > 65536 {
				return false, false
			}
			scopeStack[depth] = 0
			depth++
			if depth > maxDepth {
				maxDepth = depth
			}
			expectKey = false
		case ']':
			if depth <= 0 {
				return false, false
			}
			depth--
			expectKey = false
		case ',':
			punctCount++
			if punctCount > 65536 {
				return false, false
			}
			if depth > 0 && scopeStack[depth-1] != 0 {
				expectKey = true
			}
		case ':':
			expectKey = false
		case '"':
			kStart := i + 1
			i++
			kEnd := -1
			h := uint64(14695981039346656037)
			if jsonLayoutEsc {
				for i < e {
					if view[i] == '"' || (expectKey && view[i] >= 0x80) {
						if seenBig != nil {
							jsonSeenTablePool.Put(seenBig)
						}
						return false, false
					}
					if view[i] == '\\' {
						if i+1 >= e {
							if seenBig != nil {
								jsonSeenTablePool.Put(seenBig)
							}
							return false, false
						}
						if view[i+1] == '"' {
							kEnd = i
							i++ // point at '"'; outer loop i++ moves past '\"'
							break
						}
						if expectKey {
							if seenBig != nil {
								jsonSeenTablePool.Put(seenBig)
							}
							return false, false
						}
						switch view[i+1] {
						case '/', 'n', 'r', 't', '\\':
							i += 2
							continue
						default:
							if seenBig != nil {
								jsonSeenTablePool.Put(seenBig)
							}
							return false, false
						}
					}
					if expectKey {
						h ^= uint64(view[i])
						h *= 1099511628211
					}
					i++
				}
				if kEnd < 0 {
					if seenBig != nil {
						jsonSeenTablePool.Put(seenBig)
					}
					return false, false
				}
			} else {
				for i < e && view[i] != '"' {
					if expectKey && (view[i] == '\\' || view[i] >= 0x80) {
						if seenBig != nil {
							jsonSeenTablePool.Put(seenBig)
						}
						return false, false
					}
					if view[i] == '\\' {
						if i+1 >= e {
							if seenBig != nil {
								jsonSeenTablePool.Put(seenBig)
							}
							return false, false
						}
						switch view[i+1] {
						case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
							i += 2
							continue
						default:
							if seenBig != nil {
								jsonSeenTablePool.Put(seenBig)
							}
							return false, false
						}
					}
					if expectKey {
						h ^= uint64(view[i])
						h *= 1099511628211
					}
					i++
				}
				if i >= e {
					if seenBig != nil {
						jsonSeenTablePool.Put(seenBig)
					}
					return false, false
				}
				kEnd = i
			}
			strSlice := view[kStart:kEnd]
			if eqFoldASCII(strSlice, "content-length") || eqFoldASCII(strSlice, "transfer-encoding") ||
				eqFoldASCII(strSlice, "content_length") || eqFoldASCII(strSlice, "transfer_encoding") {
				return false, false
			}
			if expectKey && depth > 0 && scopeStack[depth-1] != 0 {
				if (len(strSlice) > 0 && (strSlice[0] == '$' || strSlice[0] == '@')) ||
					string(strSlice) == "__proto__" || string(strSlice) == "constructor" || string(strSlice) == "prototype" {
					if seenBig != nil {
						jsonSeenTablePool.Put(seenBig)
					}
					return false, false
				}
				if seenCount >= 1536 {
					return false, false
				}
				tag := (uint64(scopeStack[depth-1]) << 44) | (h & 0x00000fffffffffff)
				if tag == 0 {
					tag = 1
				}
				if seenBig == nil {
					for k := 0; k < seenCount; k++ {
						if seenSmall[k] == tag {
							return false, false
						}
					}
					if seenCount < len(seenSmall) {
						seenSmall[seenCount] = tag
						seenCount++
						expectKey = false
						break
					}
					seenBig = allocJSONSeenTable(&seenSmall)
				}
				slot := uint32(tag^(tag>>33)) & (uint32(len(seenBig)) - 1)
				for {
					cur := seenBig[slot]
					if cur == 0 {
						seenBig[slot] = tag
						seenCount++
						break
					}
					if cur == tag {
						return false, false
					}
					slot = (slot + 1) & (uint32(len(seenBig)) - 1)
				}
				expectKey = false
			}
		default:
			if expectKey || !((c >= '0' && c <= '9') || c == '-' || c == '+' || c == '.' ||
				c == 'e' || c == 'E' || c == 't' || c == 'r' || c == 'u' ||
				c == 'f' || c == 'a' || c == 'l' || c == 's' || c == 'n') {
				return false, false
			}
		}
	}
	if depth != 0 {
		if seenBig != nil {
			jsonSeenTablePool.Put(seenBig)
		}
		return false, false
	}
	if seenBig != nil {
		jsonSeenTablePool.Put(seenBig)
	}
	return true, maxDepth <= 6
}

var jsonSeenTablePool = sync.Pool{
	New: func() any { return new([2048]uint64) },
}

//go:noinline
func allocJSONSeenTable(small *[64]uint64) *[2048]uint64 {
	tbl := jsonSeenTablePool.Get().(*[2048]uint64)
	clear(tbl[:])
	for _, tag := range small {
		slot := uint32(tag^(tag>>33)) & (uint32(len(tbl)) - 1)
		for tbl[slot] != 0 {
			slot = (slot + 1) & (uint32(len(tbl)) - 1)
		}
		tbl[slot] = tag
	}
	return tbl
}

func checkStaticGraphQLL2(view []byte) bool {
	var vm [4]uint64
	for _, c := range view {
		if c >= 0x80 {
			return false
		}
		vm[c>>6] |= uint64(1) << (c & 63)
	}
	return isStrictCleanGraphQLSelectionDocLocal(view, &vm)
}

func isStrictCleanGraphQLSelectionDocLocal(view []byte, vm *[4]uint64) bool {
	n := len(view)
	if n < 12 || n > 4096 {
		return false
	}
	if !bytes.HasPrefix(view, []byte("query ")) && !bytes.HasPrefix(view, []byte("query{")) &&
		!bytes.HasPrefix(view, []byte("query\n")) && !bytes.HasPrefix(view, []byte("fragment ")) {
		return false
	}
	const gqlAllowed0 = (uint64(0x3ff) << '0') | (1 << ' ') | (1 << '\t') | (1 << '\n') | (1 << '\r') | (1 << ',')
	const gqlAllowed1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) |
		(1 << ('_' - 64)) | (1 << ('{' - 64)) | (1 << ('}' - 64))
	if (vm[0]&^gqlAllowed0) != 0 || (vm[1]&^gqlAllowed1) != 0 || (vm[2]|vm[3]) != 0 {
		return false
	}
	if bytes.Contains(view, []byte("__")) {
		return false
	}
	depth, maxDepth, opens := 0, 0, 0
	for i := 0; i < n; i++ {
		switch view[i] {
		case '{':
			depth++
			opens++
			if depth > maxDepth {
				maxDepth = depth
			}
			if depth > 8 || opens > 48 {
				return false
			}
		case '}':
			depth--
			if depth < 0 {
				return false
			}
		}
	}
	return depth == 0 && maxDepth >= 1
}

// ============================================================================
// L3 Fine-Grained Physical AST Subtree Mapping (LampMask -> ActiveGrammars)
// ============================================================================

// LampsToActiveGrammars translates the L1 ignited LampMask into fine-grained
// morpheme.Workspace AST subtree flags (GrammarASTSQL, GrammarASTMarkup,
// GrammarASTShell, GrammarASTTemplate, GrammarASTPath, GrammarASTCalls),
// physically pruning unlit subtrees and skipping 45+ SQL/JS keyword checks!
func LampsToActiveGrammars(lit LampMask, needLangObservers bool) uint32 {
	if lit == AllLampsMask {
		return 0 // ForceAllLampsLit oracle mode runs every sub-grammar unconditionally
	}
	g := morpheme.GrammarCustom

	// 1. Fine-grained AST Subtree Physical Activation
	var ast uint32
	if lit.HasAny(LampBit(LampSQLPredicate) | LampBit(LampSQLProjection) | LampBit(LampQuotedSeq) |
		LampBit(LampCtrlDelimPred) | LampBit(LampHypothesis2x)) {
		ast |= morpheme.GrammarASTSQL | morpheme.GrammarASTCalls
	}
	if lit.HasAny(LampBit(LampHTMLMarkup) | LampBit(LampStylesheetXML)) {
		ast |= morpheme.GrammarASTMarkup | morpheme.GrammarASTCalls
	}
	if lit.HasAny(LampBit(LampJSMemberCall) | LampBit(LampTaggedCall) | LampBit(LampLiteralPctCall) |
		LampBit(LampMemberWrite) | LampBit(LampNoSQLOp)) {
		ast |= morpheme.GrammarASTCalls
	}
	if lit.HasAny(LampBit(LampTemplateTag) | LampBit(LampTemplateExpr)) {
		ast |= morpheme.GrammarASTTemplate | morpheme.GrammarASTCalls
	}
	if lit.HasAny(LampBit(LampShellDispatch) | LampBit(LampTextTransfer) | LampBit(LampEscapedLinePair)) {
		ast |= morpheme.GrammarASTShell | morpheme.GrammarASTCalls
	}
	if lit.HasAny(LampBit(LampRelativePath)) {
		ast |= morpheme.GrammarASTPath
	}
	if lit.HasAny(LampBit(LampServiceURL)) {
		ast |= morpheme.GrammarASTPath | morpheme.GrammarASTCalls
	}
	if lit.Has(LampBracketOverflow) && ast == 0 {
		ast |= morpheme.GrammarASTCalls
	}
	if ast != 0 {
		g |= morpheme.GrammarShiftReduce | ast
	}

	// 2. Auxiliary Ring / Observer Sub-Modules
	if lit.HasAny(LampBit(LampJSONMembers) | LampBit(LampCountedMap) | LampBit(LampConfigLayout) | LampBit(LampTemplateExpr) | LampBit(LampTaggedCall) | LampBit(LampMemberWrite) | LampBit(LampNoSQLOp)) {
		g |= morpheme.GrammarStringsOnly
	}
	if lit.HasAny(LampBit(LampSQLProjection) | LampBit(LampSQLPredicate) | LampBit(LampHypothesis2x)) {
		g |= morpheme.GrammarProjection
	}
	if lit.HasAny(LampBit(LampHTMLMarkup) | LampBit(LampJSMemberCall) | LampBit(LampSQLPredicate) |
		LampBit(LampShellDispatch) | LampBit(LampLiteralPctCall) | LampBit(LampStylesheetXML) |
		LampBit(LampMemberWrite) | LampBit(LampNoSQLOp)) {
		g |= morpheme.GrammarCallsAndLiterals
	}
	if lit.HasAny(LampBit(LampQuotedSeq) | LampBit(LampSQLPredicate)) {
		g |= morpheme.GrammarSequences
	}
	if lit.HasAny(LampBit(LampShellDispatch) | LampBit(LampTemplateExpr) | LampBit(LampTextTransfer)) {
		g |= morpheme.GrammarApplication
	}
	if needLangObservers || lit.HasAny(PredicateLampsMask|LampBit(LampCountedMap)|LampBit(LampServiceURL)|LampBit(LampCtrlDelimPred)|LampBit(LampHypothesis2x)|LampBit(LampTextTransfer)) {
		g |= morpheme.GrammarLangObservers
	}
	return g
}

// ============================================================================
// Standalone Payload Island White-Box Diagnosis (DiagnosePayloadIslands)
// ============================================================================

var diagPayloadModelOnce = sync.OnceValues(func() (*Model, error) {
	return DefaultPayloadModel()
})

func DiagnosePayloadIslands(payload []byte, mode morpheme.InputMode, expected string) (IslandSingleDiagReport, error) {
	pm, err := diagPayloadModelOnce()
	if err != nil {
		return IslandSingleDiagReport{}, err
	}
	var hits []IslandLampHit
	lit := IgniteL1MicroDFA(payload, mode, &hits)
	level := IslandLevelL1Filtered
	if len(payload) == 0 {
		level = IslandLevelL0Silent
	} else if lit != 0 {
		if lit == LampBit(LampJSONMembers) && checkJSONDuplicateKeysL2(payload) {
			level = IslandLevelL2MicroScan
		} else if lit == LampBit(LampGraphQLSelect) && checkStaticGraphQLL2(payload) {
			level = IslandLevelL2MicroScan
		} else if lit.HasAny(ColdLampsMask) {
			level = IslandLevelL4ColdPath
		} else {
			level = IslandLevelL3Workspace
		}
	}

	wsReactive := morpheme.NewWorkspace()
	var yieldMask LampMask
	var yieldFam string
	var yieldSpan [2]int
	activeG := LampsToActiveGrammars(lit, false)
	if level >= IslandLevelL3Workspace {
		cfg := morpheme.DefaultConfig()
		cfg.Mode = mode
		cfg.DeclaredOnly = mode != morpheme.ModePayload
		cfg.ActiveGrammars = activeG
		wsReactive.Scan(payload, cfg)
		yieldMask, yieldFam, yieldSpan = inferWorkspaceYieldLamps(wsReactive)
	}

	wsForced := morpheme.NewWorkspace()
	cfgForced := morpheme.DefaultConfig()
	cfgForced.Mode = mode
	cfgForced.DeclaredOnly = mode != morpheme.ModePayload
	cfgForced.ActiveGrammars = 0
	wsForced.Scan(payload, cfgForced)
	forcedYield, forcedFam, forcedSpan := inferWorkspaceYieldLamps(wsForced)
	darkMask := forcedYield &^ lit

	pRes, derr := pm.DetectPayloadResult(payload, PayloadResultOptions{})
	if derr != nil {
		return IslandSingleDiagReport{}, derr
	}
	v2 := EmbedPayload2x(payload)
	actDims, supDims := summarizeDiagVector(&v2)

	fd := IslandFieldDiag{
		Index:             0,
		Location:          modeString(mode),
		Name:              "_payload",
		RawLen:            len(payload),
		Level:             level.String(),
		LevelID:           level,
		LitMask:           uint32(lit),
		LitLamps:          lit.Names(),
		YieldMask:         uint32(yieldMask),
		YieldLamps:        yieldMask.Names(),
		ForcedYield:       uint32(forcedYield),
		ForcedYieldFamily: forcedFam,
		ForcedYieldSpan:   forcedSpan,
		ForcedLamps:       forcedYield.Names(),
		DarkLamps:         darkMask.Names(),
		ActiveGrammars:    activeG,
		Hits:              hits,
		YieldFamily:       yieldFam,
		YieldSpan:         yieldSpan,
		Recover:           yieldMask != 0,
		Atoms:             summarizeWorkspaceAtoms(wsForced, payload),
		StackStall:        summarizeWorkspaceStall(wsForced),
	}

	rep := IslandSingleDiagReport{
		Surface:         "payload",
		Mode:            modeString(mode),
		Expected:        expected,
		ReactiveAlert:   pRes.Alert,
		ReactiveReview:  pRes.Review,
		ReactiveFamily:  pRes.Family,
		ReactiveSource:  pRes.Attribution,
		ReactiveRisk:    float32(pRes.RiskScore),
		LitMaskUnion:    uint32(lit),
		LitLamps:        lit.Names(),
		YieldMaskUnion:  uint32(yieldMask),
		YieldLamps:      yieldMask.Names(),
		ForcedYieldMask: uint32(forcedYield),
		DarkLampMask:    uint32(darkMask),
		DarkLamps:       darkMask.Names(),
		ActivatedDims:   actDims,
		SuppressedDims:  supDims,
		Fields:          []IslandFieldDiag{fd},
	}
	classifySingleDiagVerdict(&rep)
	return rep, nil
}

func inferWorkspaceYieldLamps(w *morpheme.Workspace) (LampMask, string, [2]int) {
	var ym LampMask
	var fam string
	var sp [2]int
	for _, g := range w.EffectiveIslands() {
		if g.Head.Flags&morpheme.CompFlagInsideDocFence != 0 {
			continue
		}
		switch g.Head.Kind {
		case morpheme.CompNumericComparison, morpheme.CompBinaryComparison, morpheme.CompPredicateFragment, morpheme.CompClause, morpheme.CompLogicalExpr:
			if g.Truth == morpheme.TruthConstantTrue || g.FragMask.Has(morpheme.FragLeftOpenFragment) || g.Head.Kind == morpheme.CompClause {
				ym |= LampBit(LampSQLPredicate)
				if fam == "" {
					fam, sp = ClassSQLi, [2]int{int(g.RawStart), int(g.RawEnd)}
				}
			}
		case morpheme.CompElementStart, morpheme.CompClosedElement:
			ym |= LampBit(LampHTMLMarkup)
			if fam == "" {
				fam, sp = ClassXSS, [2]int{int(g.RawStart), int(g.RawEnd)}
			}
		case morpheme.CompPipelineChain:
			ym |= LampBit(LampShellDispatch)
			if fam == "" {
				fam, sp = ClassCMDi, [2]int{int(g.RawStart), int(g.RawEnd)}
			}
		case morpheme.CompSubshellOrTemplate:
			ym |= LampBit(LampTemplateExpr)
			if fam == "" {
				fam, sp = ClassSSTI, [2]int{int(g.RawStart), int(g.RawEnd)}
			}
		case morpheme.CompPathSequence:
			ym |= LampBit(LampRelativePath)
			if fam == "" {
				fam, sp = ClassPathTraversal, [2]int{int(g.RawStart), int(g.RawEnd)}
			}
		case morpheme.CompFunctionCall:
			ym |= LampBit(LampJSMemberCall)
			if sp == ([2]int{}) {
				sp = [2]int{int(g.RawStart), int(g.RawEnd)}
			}
		}
	}
	if len(w.EffectiveProjections()) > 0 {
		p := w.EffectiveProjections()[0]
		ym |= LampBit(LampSQLProjection)
		if fam == "" {
			fam, sp = ClassSQLi, [2]int{int(p.RawStart), int(p.RawEnd)}
		}
	}
	if len(w.EffectiveSequences()) > 0 {
		s := w.EffectiveSequences()[0]
		ym |= LampBit(LampQuotedSeq)
		if fam == "" {
			fam, sp = ClassSQLi, [2]int{int(s.RawStart), int(s.RawEnd)}
		}
	}
	if interp, ok := w.CompleteInterpolation(); ok {
		if interp.Form == morpheme.PercentAngleExpression || interp.Form == morpheme.AssignedAngleExpression || interp.Form == morpheme.AssignedBraceExpression {
			ym |= LampBit(LampTemplateTag)
		} else {
			ym |= LampBit(LampTemplateExpr)
		}
		if fam == "" {
			fam, sp = ClassSSTI, [2]int{int(interp.RawStart), int(interp.RawEnd)}
		}
	}
	if d := memberWriteDecision(w); d.recover {
		ym |= LampBit(LampMemberWrite)
		if fam == "" {
			fam, sp = d.family, [2]int{int(d.start), int(d.end)}
		}
	}
	if d := recordConflict(w); d.recover {
		ym |= LampBit(LampJSONMembers)
		if fam == "" {
			fam, sp = d.family, [2]int{int(d.start), int(d.end)}
		}
	}
	return ym, fam, sp
}

func summarizeWorkspaceAtoms(w *morpheme.Workspace, raw []byte) []IslandAtomSummary {
	atoms := w.EffectiveAtomsForCheck()
	limit := min(len(atoms), 24)
	out := make([]IslandAtomSummary, 0, limit)
	for i := 0; i < limit; i++ {
		a := atoms[i]
		s := min(int(a.RawStart), len(raw))
		e := min(max(s, int(a.RawEnd)), len(raw))
		ex := string(raw[s:min(e, s+24)])
		out = append(out, IslandAtomSummary{
			Index:   i,
			Kind:    fmt.Sprintf("%v", a.Kind),
			Span:    [2]int{int(a.RawStart), int(a.RawEnd)},
			Excerpt: ex,
			Decoded: a.View != morpheme.ViewRaw || a.Transform != 0,
		})
	}
	return out
}

func summarizeWorkspaceStall(w *morpheme.Workspace) string {
	comps := w.EffectiveComposites()
	frags := w.EffectiveFragments()
	return fmt.Sprintf("status=0x%x atoms=%d comps=%d islands=%d frags=0x%x peak_depth=%d",
		uint16(w.Status), w.EffectiveTotalAtoms(), len(comps), len(w.EffectiveIslands()), uint32(frags), w.Ledger.PeakStackDepth)
}

func summarizeDiagVector(v *PVec2x) (activated, suppressed []IslandDimScore) {
	for d := 24; d < 88; d++ {
		val := v[d]
		if val < 0.05 {
			continue
		}
		item := IslandDimScore{Dim: d, Name: allDimSpecs[d].Name, Value: val}
		if d >= Dim2xSuppressProse && d <= Dim2xSuppressCleanStruct {
			suppressed = append(suppressed, item)
		} else {
			activated = append(activated, item)
		}
	}
	return activated, suppressed
}

func classifySingleDiagVerdict(rep *IslandSingleDiagReport) {
	exp := strings.ToLower(strings.TrimSpace(rep.Expected))
	if exp == "" {
		rep.Diagnosis = "Exploratory white-box lamp & L0–L4 trace complete."
		return
	}
	expectBenign := exp == "benign" || exp == "allow" || exp == "clean" || exp == "0"
	if expectBenign {
		if !rep.ReactiveAlert {
			rep.FPBucket = FPTriageAligned
			if rep.LitMaskUnion == 0 {
				rep.Diagnosis = "Aligned benign: L0/L1 suppressed all 24 lamps (zero island overhead)."
			} else if rep.YieldMaskUnion == 0 {
				rep.Diagnosis = fmt.Sprintf("Aligned benign: L1 lit %v, but L2/L3 certified zero attack spans (dry-fire candidate if frequent).", rep.LitLamps)
			} else {
				rep.Diagnosis = "Aligned benign: syntax observed without escape/attack confirmation; downstream classifier allowed."
			}
			return
		}
		if rep.YieldMaskUnion == 0 {
			rep.FPBucket = FPTriageNonIslandDownstream
			rep.Diagnosis = fmt.Sprintf("FP outside island yield (source=%q, lit=%v, yield=[]): inspect non-island behavior proof or forest/MLP threshold.", rep.ReactiveSource, rep.LitLamps)
		} else if len(rep.SuppressedDims) == 0 {
			rep.FPBucket = FPTriageL1PseudoPrefix
			rep.Diagnosis = fmt.Sprintf("FP with island yield %v (lit=%v): check L1 ignition specificity or missing escape-boundary guard (E_esc == 0).", rep.YieldLamps, rep.LitLamps)
		} else {
			rep.FPBucket = FPTriageL3BenignSyntaxNoEsc
			rep.Diagnosis = fmt.Sprintf("FP on valid syntax %v despite suppression dims: add minimal-edit benign/escaped contrastive pair or tighten boundary escape requirement.", rep.YieldLamps)
		}
		return
	}

	if rep.ReactiveAlert {
		rep.FNBucket = FNTriageAligned
		rep.Diagnosis = fmt.Sprintf("Aligned detection: Alert=true (family=%q, lit=%v, yield=%v).", rep.ReactiveFamily, rep.LitLamps, rep.YieldLamps)
		return
	}
	if rep.DarkLampMask != 0 || (rep.ForcedVerdictAvailable && rep.ForcedAlert && !rep.ReactiveAlert) || (rep.ForcedYieldMask != 0 && rep.YieldMaskUnion == 0) {
		rep.FNBucket = FNTriageL1DarkLamp
		rep.Diagnosis = fmt.Sprintf("%s: Compare activation, field boundaries and forced grammar candidates for lamps %v. Confirm the field context and actual verdict before attributing a miss.", FNTriageL1DarkLamp, rep.DarkLamps)
		return
	}
	if rep.ForcedYieldMask == 0 {
		rep.FNBucket = FNTriageL2GrammarMiss
		rep.Diagnosis = fmt.Sprintf("%s: Lamps %v lit, but even ForceAllLampsLit produced YieldMask=0. Inspect Atom stream & shift-reduce stack stall.", FNTriageL2GrammarMiss, rep.LitLamps)
		return
	}
	rep.FNBucket = FNTriageL3ModelSuppressed
	rep.Diagnosis = fmt.Sprintf("%s: Inspect the evidence for grammar candidates %v and the final non-alert decision (risk=%.4f, suppressors=%d).", FNTriageL3ModelSuppressed, rep.YieldLamps, rep.ReactiveRisk, len(rep.SuppressedDims))
}

func modeString(m morpheme.InputMode) string {
	switch m {
	case morpheme.ModeQuery:
		return "query"
	case morpheme.ModeForm:
		return "form"
	case morpheme.ModeJSON:
		return "json"
	case morpheme.ModeHTTPField:
		return "http_field"
	default:
		return "payload"
	}
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func (r IslandSingleDiagReport) FormatMarkdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# SecVec Grammar-Island White-Box Diagnosis (%s / %s)\n\n", r.Surface, r.Mode)
	fmt.Fprintf(&b, "- **Expected**: `%s`\n", firstNonEmpty(r.Expected, "exploratory"))
	fmt.Fprintf(&b, "- **Reactive Verdict**: `Alert=%t, Review=%t, Family=%q, Source=%q, Risk=%.4f`\n",
		r.ReactiveAlert, r.ReactiveReview, r.ReactiveFamily, r.ReactiveSource, r.ReactiveRisk)
	if r.ForcedVerdictAvailable {
		fmt.Fprintf(&b, "- **Forced HTTP verdict**: `Alert=%t, Review=%t, Family=%q, Risk=%.4f`\n", r.ForcedAlert, r.ForcedReview, r.ForcedFamily, r.ForcedRisk)
	}
	fmt.Fprintf(&b, "- **Forced grammar candidates**: `%v`\n", LampMask(r.ForcedYieldMask).Names())
	if r.FNBucket != "" {
		fmt.Fprintf(&b, "- **FN Triage Verdict**: **`%s`**\n", r.FNBucket)
	}
	if r.FPBucket != "" {
		fmt.Fprintf(&b, "- **FP Triage Verdict**: **`%s`**\n", r.FPBucket)
	}
	fmt.Fprintf(&b, "- **Diagnosis**: %s\n\n", r.Diagnosis)

	if len(r.Fields) > 0 {
		b.WriteString("## Per-Field L0–L4 Ignition & Reduction Trace\n\n")
		for _, f := range r.Fields {
			if f.ZeroSignalSkip && f.LitMask == 0 && f.ForcedYield == 0 {
				continue
			}
			fmt.Fprintf(&b, "### Field #%d `[%s]` `%s` (%d bytes) -> `%s`\n", f.Index, f.Location, f.Name, f.RawLen, f.Level)
			fmt.Fprintf(&b, "- **LitLamps**: `%v` | **YieldLamps**: `%v` | **DarkLamps**: `%v` | **ActiveGrammars**: `0x%08x`\n",
				f.LitLamps, f.YieldLamps, f.DarkLamps, f.ActiveGrammars)
			if f.YieldFamily != "" {
				fmt.Fprintf(&b, "- **Yielded Span**: `%s` @ `raw[%d..%d)` (`recover=%t`)\n", f.YieldFamily, f.YieldSpan[0], f.YieldSpan[1], f.Recover)
			}
			if f.ForcedYieldFamily != "" {
				fmt.Fprintf(&b, "- **Forced grammar span**: `%s` @ `raw[%d..%d)`\n", f.ForcedYieldFamily, f.ForcedYieldSpan[0], f.ForcedYieldSpan[1])
			}
			for _, h := range f.Hits {
				fmt.Fprintf(&b, "  - `%s` LIT @ `raw[%d..%d]` (`raw=%q` -> `logical=%q`)\n",
					h.Lamp, h.WireSpan[0], h.WireSpan[1], h.RawExcerpt, h.LogicalExcerpt)
			}
			if f.StackStall != "" && (r.FNBucket == FNTriageL2GrammarMiss || len(f.DarkLamps) > 0) {
				fmt.Fprintf(&b, "- **Reducer State**: `%s`\n", f.StackStall)
			}
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func (r IslandCorpusProfileReport) FormatMarkdown() string {
	var b strings.Builder
	b.WriteString("# SecVec L0–L4 Reactive Grammar-Island Corpus Profile\n\n")
	fmt.Fprintf(&b, "- **Requests**: `%d` | **Total Fields**: `%d` | **Eligible Query/Body Fields**: `%d`\n",
		r.Funnel.TotalRequests, r.Funnel.TotalFields, r.Funnel.EligibleQueryBody)
	fmt.Fprintf(&b, "- **Elapsed**: `%.2f ms` | **Workspace Bypass Rate**: **`%.2f%%`**\n",
		r.ElapsedMs, r.Funnel.WorkspaceBypassPct)
	if r.OracleVerified {
		fmt.Fprintf(&b, "- **`ForceAllLampsLit` Differential Oracle**: **`DarkLampBugs = %d`** (`AlertDrift = %d`)\n",
			r.DarkLampBugs, r.AlertDriftCount)
	}
	b.WriteString("\n## L0–L4 Multi-Level Interception Funnel\n\n")
	b.WriteString("| Tier | Fields | Share of Total Fields | Share of Query/Body |\n")
	b.WriteString("| :--- | ---: | ---: | ---: |\n")
	tot := float64(max(1, r.Funnel.TotalFields))
	elig := float64(max(1, r.Funnel.EligibleQueryBody))
	fmt.Fprintf(&b, "| Zero-Signal Pre-C99 / Non-Island | %d | %.2f%% | — |\n",
		r.Funnel.ZeroSignalSkipped+r.Funnel.IneligibleFields, 100*float64(r.Funnel.ZeroSignalSkipped+r.Funnel.IneligibleFields)/tot)
	fmt.Fprintf(&b, "| **L0 Physical Silence (`O(1)` Mask)** | %d | %.2f%% | %.2f%% |\n",
		r.Funnel.L0SilentCount, 100*float64(r.Funnel.L0SilentCount)/tot, 100*float64(r.Funnel.L0SilentCount)/elig)
	fmt.Fprintf(&b, "| **L1 `1..X` Byte Micro-DFA Filtered** | %d | %.2f%% | %.2f%% |\n",
		r.Funnel.L1FilteredCount, 100*float64(r.Funnel.L1FilteredCount)/tot, 100*float64(r.Funnel.L1FilteredCount)/elig)
	fmt.Fprintf(&b, "| **L2 Dedicated Micro-Scanner Certified** | %d | %.2f%% | %.2f%% |\n",
		r.Funnel.L2MicroScanCount, 100*float64(r.Funnel.L2MicroScanCount)/tot, 100*float64(r.Funnel.L2MicroScanCount)/elig)
	fmt.Fprintf(&b, "| **L3 `ActiveGrammars` Workspace** | %d | %.2f%% | %.2f%% |\n",
		r.Funnel.L3WorkspaceCount, 100*float64(r.Funnel.L3WorkspaceCount)/tot, 100*float64(r.Funnel.L3WorkspaceCount)/elig)
	fmt.Fprintf(&b, "| **L4 Cold Long-Tail Production** | %d | %.2f%% | %.2f%% |\n\n",
		r.Funnel.L4ColdPathCount, 100*float64(r.Funnel.L4ColdPathCount)/tot, 100*float64(r.Funnel.L4ColdPathCount)/elig)

	b.WriteString("## Per-Lamp Ignition Frequency, Yield & Dry-Fire Audit (24 Lamps)\n\n")
	if r.CompareLegacy {
		b.WriteString("| ID | Lamp | Group | Legacy Lit | Legacy DryFire | L0–L4 Lit | Yield | L0–L4 DryFire | Lit Reduction | Impact | Time (ms) |\n")
		b.WriteString("| ---: | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
		for _, s := range r.Lamps {
			fmt.Fprintf(&b, "| %d | `%s` | %s | %d | %.2f%% | %d | %d | %.2f%% | %.2f%% | %d | %.2f |\n",
				s.LampID, s.Lamp, s.Group, s.LegacyLitCount, 100*s.LegacyDryFireRate,
				s.LitCount, s.YieldCount, 100*s.DryFireRate, s.LitReductionPct, s.ImpactCount, s.TotalMs)
		}
	} else {
		b.WriteString("| ID | Lamp | Group | LitCount | YieldCount | DryFireRate | ImpactCount | TotalMs |\n")
		b.WriteString("| ---: | :--- | :--- | ---: | ---: | ---: | ---: | ---: |\n")
		for _, s := range r.Lamps {
			fmt.Fprintf(&b, "| %d | `%s` | %s | %d | %d | %.2f%% | %d | %.2f |\n",
				s.LampID, s.Lamp, s.Group, s.LitCount, s.YieldCount, 100*s.DryFireRate, s.ImpactCount, s.TotalMs)
		}
	}
	return b.String()
}

//go:build minirehs_regions

package secvec

import (
	"unicode"
	"unicode/utf8"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/plans"

	"github.com/yaklang/secvec/vecplan"
)

var fieldLexMask = vecplan.FieldLexicon()

var fieldAnchorClassifier = func() *ragel.TrackClassifier {
	var exprs [27]string
	var prefixMask uint64
	quote := func(s string, fold bool) string {
		var buf []byte
		if fold {
			buf = append(buf, "(?i:"...)
		}
		for i := 0; i < len(s); i++ {
			c := s[i]
			switch c {
			case '\\', '.', '+', '*', '?', '(', ')', '|', '[', ']', '{', '}', '^', '$':
				buf = append(buf, '\\', c)
			default:
				buf = append(buf, c)
			}
		}
		if fold {
			buf = append(buf, ')')
		}
		return string(buf)
	}
	join := func(fold bool, terms ...string) string {
		var out string
		for i, t := range terms {
			if i > 0 {
				out += "|"
			}
			out += quote(t, fold)
		}
		return out
	}
	setExact := func(bit uint8, fold bool, terms ...string) {
		exprs[bit] = join(fold, terms...)
	}
	setPfx := func(bit uint8, fold bool, terms ...string) {
		prefixMask |= uint64(1) << bit
		if exprs[bit] != "" {
			exprs[bit] += "|" + join(fold, terms...)
		} else {
			exprs[bit] = join(fold, terms...)
		}
	}
	setExact(0, false,
		"javascript:;", "javascript:void(0)", "javascript:void(0);",
		"javascript: void(0)", "javascript: void(0);",
		"javascript:void('0')", "javascript:void('0');",
		"javascript: void('0')", "javascript: void('0');",
	)
	setExact(1, false,
		"same-origin", "same-site", "cross-site", "none",
		"cors", "navigate", "no-cors", "websocket",
		"empty", "document", "iframe", "image", "script", "style", "font",
		"?1", "?0", "1", "0",
		"u=0, i", "u=1, i", "u=4, i", "u=0", "u=1", "i",
	)
	setExact(2, false, `""`, "?0", "?1")
	setExact(3, true,
		"application/json; charset=utf-8", "application/json;charset=utf-8",
		"text/html; charset=utf-8", "text/plain; charset=utf-8",
		"application/x-www-form-urlencoded; charset=utf-8",
	)
	setExact(4, false,
		"CON", "PRN", "AUX",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
	)
	setExact(5, true, "http/0.9", "http/1.0", "http/1.2", "http/2.0")
	setPfx(6, true, "+a")
	setPfx(7, true, "%2b")
	setPfx(8, true, "mv ", "cp ", "dd ", "id ", "sh ", "nc ", "rm ", "ls ")
	setPfx(9, true, "data:", "phar:", "http/")
	setPfx(10, true, "file:")
	setPfx(11, true, "get ", "post ", "put ", "delete ", "patch ", "propfind ")
	setPfx(12, false, "eyJ")
	setPfx(13, false, "YTox", "PD", "PH", "PC", "PG", "PK")
	setPfx(14, true, "aced")
	setPfx(15, false, "PD", "PH", "PC", "PG", "PK", "BAh", "UEs", "TVq", "Tzo", "f0V", "YTo", "Czo", "_wE")
	setPfx(15, true, "eyj", "ro0a", "gasv", "aced", "ac ed", "ac-ed", "ac:ed")
	setPfx(16, true, "/tmp/php")
	setPfx(17, true, "http://")
	setPfx(18, true, "https://")
	setPfx(19, true, "http%3a%2f%2f")
	setPfx(20, true, "%2f%2f")
	setPfx(21, true, "%2f%2f%2f")
	setPfx(22, false, "//")
	setPfx(23, false, "///")
	setPfx(24, false, "```")
	setPfx(25, true, "select ", "update ", "delete ", "insert ", "with ", "/*",
		"<selectkey", "<if ", "<where", "<trim ", "<choose", "<foreach ", "<include ", "<![cdata[", "${")
	setPfx(26, true, `\u0000`)

	ac, err := ragel.CompileASCIIClassifier(exprs[:], 1024)
	if err != nil {
		panic(err)
	}
	tc, err := ragel.CompileTrackClassifier(ac, ragel.TrackMaskRaw|ragel.TrackMaskDecoded, prefixMask)
	if err != nil {
		panic(err)
	}
	return tc
}()

var (
	viewPctFormKeepNul = plans.ParameterViews().FormKeepNUL
	viewPctLitKeepNul  = plans.ParameterViews().LiteralKeepNUL
	viewPctFormUTF8    = plans.ParameterViews().FormUTF8
	viewPctLitUTF8     = plans.ParameterViews().LiteralUTF8
)

var fieldContainers = vecplan.CompileContainers(destinationSyntax)
var httpWireFormatPlan = fieldContainers.Formats

var scalarSignals = vecplan.ScalarSignals()
var httpScalarProofMask = scalarSignals.Base

var cookiePairs = vecplan.CookiePairShape(cookieAssignmentPlan, destinationSyntax, referenceWeb, assignmentNonLabel, assignmentVerb|assignmentLength)

var (
	httpSQLBoolWords = func() *ragel.ASCIIClassifier {
		c, err := ragel.CompileASCIIClassifier([]string{`(?i:or|and|xor)`}, 128)
		if err != nil {
			panic(err)
		}
		return c
	}()

	httpCmdOpWords = func() *ragel.ASCIIClassifier {
		c, err := ragel.CompileASCIIClassifier([]string{
			`(?i:id|whoami|pwd|uname|ls|cat|head|tail|env|printenv|sh|bash|dash|zsh|ksh|cmd|cmd\.exe|powershell|curl|wget|nc|ncat|netcat|ping|nslookup|dig|python|python3|perl|ruby|php|awk|sed|find|chmod|chown|tar|dd|cp|mv|rm|kill|ps|netstat|ifconfig|ipconfig|hostname|groups|getent|dir|type|ver|systeminfo|tasklist|net)`,
			`(?i:wget)`,
			`(?i:curl)`,
		}, 512)
		if err != nil {
			panic(err)
		}
		return c
	}()

	httpPipeShellWords = func() *ragel.ASCIIClassifier {
		c, err := ragel.CompileASCIIClassifier([]string{`(?i:sh|bash|/bin/sh|/bin/bash)`}, 128)
		if err != nil {
			panic(err)
		}
		return c
	}()

	httpJSSinkWords = func() *ragel.ASCIIClassifier {
		c, err := ragel.CompileASCIIClassifier([]string{
			`(?i:alert|prompt|confirm|eval|function|constructor|cookie|domain|location|innerhtml|outerhtml|document|window|settimeout|setinterval|fromcharcode|atob|fetch|sendbeacon|import|execscript|open)`,
		}, 512)
		if err != nil {
			panic(err)
		}
		return c
	}()

	httpPathExtClassifier = fieldplan.CompileWireForms(
		fieldplan.ExecExtensions,
		fieldplan.AlternateExtensions,
		fieldplan.PrimaryExtensions,
		fieldplan.TailExtensions,
		fieldplan.MediaExtensions,
		"(?i:phar)", "(?i:asp|aspx|ashx|asmx)", "(?i:exe|war|dll|bat|cmd|msi)",
		"(?i:htaccess|inc)", "(?i:jspx)", "(?i:jsp)",
		"(?i:gz|bz2|bak|old|orig|tmp)", "(?i:tar)",
	)

	httpPathNameSpec = func() *ragel.PathNameSpec {
		cfgNames, err := ragel.CompileASCIIClassifier([]string{
			`(?i:\.htaccess|\.htpasswd|\.user\.ini|web\.config)`,
		}, 512)
		if err != nil {
			panic(err)
		}
		cfgSuf, err := ragel.CompileLiteralMask([]ragel.LiteralBit{
			{Bit: 0, Text: ".htaccess"}, {Bit: 0, Text: ".user.ini"}, {Bit: 0, Text: "web.config"},
		})
		if err != nil {
			panic(err)
		}
		sensPath, err := ragel.CompileLiteralMask([]ragel.LiteralBit{
			{Bit: 0, Text: "/etc/"}, {Bit: 0, Text: `\etc\`},
			{Bit: 0, Text: "/var/spool/cron"}, {Bit: 0, Text: "/root/"},
		})
		if err != nil {
			panic(err)
		}
		encCtrl := make([]ragel.LiteralBit, len(encodedFilenamePatterns))
		for i, p := range encodedFilenamePatterns {
			encCtrl[i] = ragel.LiteralBit{Bit: 0, Text: p.lit}
		}
		encCtrlMask, err := ragel.CompileLiteralMask(encCtrl)
		if err != nil {
			panic(err)
		}
		dotAlias, err := ragel.CompileLiteralMask([]ragel.LiteralBit{
			{Bit: 0, Text: "\xef\xbc\x8e"}, {Bit: 0, Text: "\xe3\x80\x82"},
			{Bit: 0, Text: "%ef%bc%8e"}, {Bit: 0, Text: "%e3%80%82"},
			{Bit: 0, Text: `\uff0e`}, {Bit: 0, Text: `\u3002`},
		})
		if err != nil {
			panic(err)
		}
		travMask, err := ragel.CompileLiteralMask([]ragel.LiteralBit{
			{Bit: 0, Text: "%2e%2e/"}, {Bit: 0, Text: `%2e%2e\`},
		})
		if err != nil {
			panic(err)
		}
		return &ragel.PathNameSpec{
			ExtClassifier:         httpPathExtClassifier,
			ExactNameClassifier:   cfgNames,
			SuffixMask:            cfgSuf,
			ControlMask:           encCtrlMask,
			DotAliasMask:          dotAlias,
			DotAliasTokens:        []string{"\xef\xbc\x8e", "\xe3\x80\x82", "%ef%bc%8e", "%e3%80%82", `\uff0e`, `\u3002`},
			TraversalMask:         travMask,
			StripTokens:           []string{"%e2%80%8b", `\u200b`},
			PrefixMask:            sensPath,
			SubExprWordClassifier: httpCmdOpWords,
			SyntaxMask:            httpPathSyntaxMask,
			AttrSplitTokens:       httpPathAttrSplitTokens,
			MultibyteQuoteTokens:  httpPathMultibyteQuoteTokens,
			PaddedDotTokens:       httpPathPaddedDotTokens,
			NulEscTokens:          httpPathNulEscTokens,
			MaxBytes:              512,
		}
	}()

	archiveLayout = vecplan.NewArchiveLayout(maxProofBytes)

	lineDecls   = vecplan.LineDeclarations()
	configDecls = vecplan.ConfigDeclarations()
	styleDecls  = vecplan.StyleDeclarations()

	httpJSONStructureSpec = func() *ragel.JSONStructureSpec {
		mustMask := func(terms ...string) *ragel.LiteralMask {
			bits := make([]ragel.LiteralBit, len(terms))
			for i, t := range terms {
				bits[i] = ragel.LiteralBit{Bit: 0, Text: t}
			}
			m, err := ragel.CompileLiteralMask(bits)
			if err != nil {
				panic(err)
			}
			return m
		}
		return &ragel.JSONStructureSpec{
			MaxBytes:      maxProofBytes,
			KeyVocab:      argumentVocabulary,
			KeyRoleByID:   vecplan.MemberMaskTable(),
			ValClassifier: vecplan.MemberValues(),
			ValMasks: [4]*ragel.LiteralMask{
				0: mustMask("/bin/sh", "/bin/bash", "cmd.exe", "powershell", "whoami", "id;", ";id", "|id", "$(id)", "`id`", "curl ", "wget ", "nc ", "bash -", "sh -c", "python -c", "perl -e", "cat /etc/", "rm -rf", "uname -", "--upload-pack=", "--receive-pack=", "--to-command=", "--use-compress-program=", "--rsh-command=", "--unzip-command=", "--checkpoint-action=exec=", "-exec ", "-o proxycommand="),
				1: mustMask(" union ", " select ", "' or ", "\" or ", "1=1", "sleep(", "pg_sleep(", "waitfor "),
				2: mustMask("this.isadmin", "this.password", "sleep(", "return true", "return 1", "function()", "'; return ", "' || '1'=='1", "' || 1==1", "script load "),
				3: mustMask("/../", "/..", `\..\`, "..", "/etc/", "/proc/", "__proto__", "constructor/prototype", "constructor"),
			},
			Fold:               scalarFoldPlan,
			Reference:          destinationSyntax,
			ArrayConflictRoles: vecplan.KeyRole,
			ArrayConflictPair:  [2]uint64{vecplan.ValHigh, vecplan.ValLow},
			Rules: []ragel.JSONPairRule{
				{KeyRole: vecplan.KeyMethodOverride, ValClassBits: vecplan.ValVerbDelete, ValMaskIdx: -1, OutBit: 0},                                                   // 0: smuggle method override
				{KeyRole: vecplan.KeyAlg, ValClassBits: vecplan.ValAlgNone, ValMaskIdx: -1, OutBit: 1},                                                                 // 1: alg=none
				{KeyRole: vecplan.KeyTokenPayload, ValMaskIdx: -1, OutBit: 2},                                                                                          // 2: token payload present
				{KeyRole: vecplan.KeyKid, ValMaskIdx: 3, OutBit: 3},                                                                                                    // 3: kid traversal/sensitive path
				{KeyRole: vecplan.KeyRole | vecplan.KeyAdmin, ValClassBits: vecplan.ValHigh | vecplan.ValBoolTrue, RequireEscapedKey: true, ValMaskIdx: -1, OutBit: 4}, // 4: escaped auth key
				{KeyRole: vecplan.KeyQueryOp, RequireEscapedKey: true, ValMaskIdx: -1, OutBit: 5},                                                                      // 5: escaped query op
				{KeyRole: vecplan.KeyQueryExec | vecplan.KeyQueryMatchAll, ValMaskIdx: -1, OutBit: 6},                                                                  // 6: query exec/matchall
				{KeyRole: vecplan.KeyEscapedProto, RequireEscapedKey: true, ValMaskIdx: -1, OutBit: 7},                                                                 // 7: escaped proto
				{KeyRole: vecplan.KeyCmd, ValMaskIdx: 0, OutBit: 8},                                                                                                    // 8: cmd value
				{ParentRole: vecplan.KeyScriptOwner, ValMaskIdx: 0, OutBit: 8},                                                                                         // 8: scripts.* cmd value
				{KeyRole: vecplan.KeyArgs, RequireInArray: true, ValMaskIdx: 0, OutBit: 8},                                                                             // 8: args[] exec option
				{KeyRole: vecplan.KeyAction, RequireInArray: true, ValMaskIdx: 1, OutBit: 9},                                                                           // 9: action[] SQL predicate
				{KeyRole: vecplan.KeyPatchOp, ValClassBits: vecplan.ValPatchOp, ValMaskIdx: -1, OutBit: 10},                                                            // 10: json-patch op
				{KeyRole: vecplan.KeyPatchPath, ValMaskIdx: 3, OutBit: 11},                                                                                             // 11: json-patch bad path
				{KeyRole: vecplan.KeyRPCVer, ValClassBits: vecplan.ValRPCVer, ValMaskIdx: -1, OutBit: 12},                                                              // 12: jsonrpc version
				{KeyRole: vecplan.KeyRPCMethod, ValMaskIdx: 3, OutBit: 13},                                                                                             // 13: jsonrpc bad method
				{KeyRole: vecplan.KeyFetchURL, RequireNonPublicRef: true, ValMaskIdx: -1, OutBit: 14},                                                                  // 14: SSRF fetch URL
				{KeyRole: vecplan.KeyPrivBool | vecplan.KeyEscalateBool, ParentRole: vecplan.KeySecCtx, ValClassBits: vecplan.ValBoolTrue, ValMaskIdx: -1, OutBit: 15}, // 15: k8s priv
				{KeyRole: vecplan.KeyCapAdd, RequireInArray: true, ValClassBits: vecplan.ValCapAdmin, ValMaskIdx: -1, OutBit: 15},                                      // 15: SYS_ADMIN
				{KeyRole: vecplan.KeyMountPath, ParentRole: vecplan.KeyHostPath, ValClassBits: vecplan.ValSensitiveMount, ValMaskIdx: -1, OutBit: 15},                  // 15: hostPath mount
				{ValMaskIdx: 2, OutBit: 16},                            // 16: NoSQL scalar string
				{RequireInnerDollar: true, ValMaskIdx: -1, OutBit: 17}, // 17: double-encoded JSON dollar
			},
		}
	}()

	httpKVListSpec     = plans.AssignmentList(maxProofBytes)
	httpAssignmentList = func() *ragel.KVListPlan {
		p, err := ragel.CompileKVList(httpKVListSpec)
		if err != nil {
			panic(err)
		}
		return p
	}()

	httpSplitTailSpecs = func() [4]ragel.SplitTailSpec {
		tmplMask, err := ragel.CompileLiteralMask([]ragel.LiteralBit{
			{Bit: 0, Text: "{{"}, {Bit: 0, Text: "${"}, {Bit: 0, Text: "#{"}, {Bit: 0, Text: "<%"},
		})
		if err != nil {
			panic(err)
		}
		var arr [4]ragel.SplitTailSpec
		for i := 0; i < 4; i++ {
			arr[i] = ragel.SplitTailSpec{
				MaxBytes:            24576,
				MinPrefixLen:        256,
				WordClassifier:      httpCmdOpWords,
				PipeRightClassifier: httpPipeShellWords,
				TailMask:            tmplMask,
				Percent:             viewPctFormUTF8,
				DecodeForm:          i&1 != 0,
				DecodeJSON:          i&2 != 0,
			}
		}
		return arr
	}()

	httpArrowOuterMask = func() *ragel.LiteralMask {
		m, err := ragel.CompileLiteralMask([]ragel.LiteralBit{
			{Bit: 0, Text: "exposeinmainworld("},
			{Bit: 1, Text: ".on("},
			{Bit: 1, Text: ".handle("},
		})
		if err != nil {
			panic(err)
		}
		return m
	}()

	httpDirFilterSpec = func() *ragel.FilterExprSpec {
		mustWords := func(words ...string) *ragel.ASCIIClassifier {
			var buf []byte
			buf = append(buf, "(?i:"...)
			for i, s := range words {
				if i > 0 {
					buf = append(buf, '|')
				}
				for j := 0; j < len(s); j++ {
					c := s[j]
					if c == '$' || c == '.' || c == '+' || c == '*' || c == '?' || c == '(' || c == ')' || c == '[' || c == ']' || c == '\\' {
						buf = append(buf, '\\')
					}
					buf = append(buf, c)
				}
			}
			buf = append(buf, ')')
			p, err := ragel.CompileASCIIClassifier([]string{string(buf)}, 512)
			if err != nil {
				panic(err)
			}
			return p
		}
		scalarDanger, err := ragel.CompileLiteralMask([]ragel.LiteralBit{
			{Bit: 0, Text: `eval "return `}, {Bit: 0, Text: `eval 'return `}, {Bit: 0, Text: "redis.call("},
			{Bit: 0, Text: "evalsha "}, {Bit: 0, Text: "script load "}, {Bit: 0, Text: "'; return "},
			{Bit: 0, Text: "' || '1'=='1"}, {Bit: 0, Text: "' || 1==1"},
		})
		if err != nil {
			panic(err)
		}
		return &ragel.FilterExprSpec{
			SafeOpWords: mustWords(
				"$exists", "$gt", "$gte", "$lt", "$lte", "$in", "$nin", "$all",
				"$not", "$nor", "$eq", "$size", "$type", "$elemmatch", "$and", "$or", "$mod",
			),
			FlaggedOpWords: mustWords(
				"$where", "$eval", "$accumulator", "$function", "$jsonschema", "$unset", "$rename",
			),
			ScopedParentKeys: mustWords(
				"role", "roles", "username", "user_name", "account", "account_id",
				"email", "password", "passwd", "pass", "pwd", "token", "secret", "auth",
				"admin", "is_admin", "permission", "permissions", "scope", "session", "uid", "gid", "login", "owner",
			),
			ScalarMask: scalarDanger,
		}
	}()

	httpDirFilterSpecNoScalar = func() *ragel.FilterExprSpec {
		c := *httpDirFilterSpec
		c.ScalarMask = nil
		return &c
	}()

	ordinaryPathSpec, plainPathSpec = func() (*ragel.PathNameSpec, *ragel.PathNameSpec) {
		p := *httpPathNameSpec
		p.ExactNameClassifier, p.PrefixMask = nil, nil
		plain := p
		plain.StripTokens = nil
		return &p, &plain
	}()
)

const (
	svFileExtArchive uint64 = 1 << 11
	svFileExtTar     uint64 = 1 << 12
)

var primaryScriptExtMask = func() *ragel.LiteralMask {
	var specs []ragel.LiteralBit
	for i := 0; i < len(fieldplan.PrimarySpellings); {
		j := i
		for j < len(fieldplan.PrimarySpellings) && fieldplan.PrimarySpellings[j] != '|' {
			j++
		}
		if j > i {
			specs = append(specs, ragel.LiteralBit{Bit: 0, Text: "." + fieldplan.PrimarySpellings[i:j]})
		}
		i = j + 1
	}
	m, err := ragel.CompileLiteralMask(specs)
	if err != nil {
		panic(err)
	}
	return m
}()

var httpReqRecordEvalSpec = func() ragel.RequestRecordEvalSpec {
	methods, err := ragel.CompileASCIIClassifier([]string{
		`GET|HEAD|POST|PUT|DELETE|PATCH|OPTIONS|MOVE|COPY|PROPFIND|MKCOL|TRACE|CONNECT`,
	}, 256)
	if err != nil {
		panic(err)
	}
	destMask, err := ragel.CompileLiteralMask([]ragel.LiteralBit{
		{Bit: 0, Text: "/etc/"}, {Bit: 0, Text: "/proc/"}, {Bit: 0, Text: "/var/run/"},
	})
	if err != nil {
		panic(err)
	}
	forbidH2, err := ragel.CompileASCIIClassifier([]string{
		`(?i:connection|keep-alive|proxy-connection|transfer-encoding|upgrade)`,
	}, 256)
	if err != nil {
		panic(err)
	}
	clsHdrs, err := ragel.CompileASCIIClassifier([]string{
		`(?i:x-original-url|x-rewrite-url|x-forwarded-user|x-custom-ip-authorization|x-remote-user|x-authenticated-user)`,
		`(?i:authorization)`,
		`(?i:x-http-method-override|x-method-override|x-original-method)`,
		`(?i:x-forwarded-host)`,
	}, 512)
	if err != nil {
		panic(err)
	}
	return ragel.RequestRecordEvalSpec{
		Plan:              requestExcerptPlan,
		HostRole:          recordHost,
		ContentTypeRole:   recordCT,
		ContentLengthRole: recordCL,
		TransferEncRole:   recordTE,
		DepthRole:         requestDepth,
		DestinationRole:   requestDestination,
		ChunkedClass:      recordHasChunked,
		MediaClassMask:    recordJSONEssence | recordFormEssence | recordMultipartEssence,
		MethodWords:       methods,
		SensitiveDestMask: destMask,
		DestExtMask:       primaryScriptExtMask,
		ForbiddenH2Roles:  forbidH2,
		ClassifiedHdrs:    clsHdrs,
		BodyJSONSpec:      httpJSONStructureSpec,
		QueryKVSpec:       &httpKVListSpec,
	}
}()

// scalarFoldAllowedLeadMask3 is the exact bitmask of UTF-8 lead bytes [0xc0..0xff]
// that have at least one mapped codepoint in scalarFoldPlan.
var scalarFoldAllowedLeadMask3 = compileScalarFoldLeadMask()

func compileScalarFoldLeadMask() uint64 {
	var m uint64
	mark := func(r rune) {
		var buf [4]byte
		if n := utf8.EncodeRune(buf[:], r); n >= 2 && buf[0] >= 0xc0 {
			m |= uint64(1) << (buf[0] - 192)
		}
	}
	markRange := func(lo, hi rune) {
		for r := lo; r <= hi; r++ {
			mark(r)
		}
	}
	markRange(0x80, 0x9f)
	mark(0xad)
	mark(0x180e)
	markRange(0x300, 0x36f)
	markRange(0x200b, 0x200f)
	markRange(0x202a, 0x202e)
	markRange(0x2060, 0x2069)
	mark(0xfe0f)
	mark(0xfeff)
	mark(0xe0001)
	markRange(0x1d400, 0x1d6a3)
	markRange(0x1d7ce, 0x1d7ff)
	for _, r := range "ΑαАаСсΕЕеΙιІіİıKΜМΝνΟОοоΡРрЅѕſΤТΧХх⁄∕。｡․" {
		mark(r)
	}
	for _, s := range unicode.White_Space.R16 {
		for r := rune(s.Lo); r <= rune(s.Hi); r += rune(s.Stride) {
			if r >= utf8.RuneSelf {
				mark(r)
			}
		}
	}
	for _, s := range unicode.White_Space.R32 {
		for r := rune(s.Lo); r <= rune(s.Hi); r += rune(s.Stride) {
			if r >= utf8.RuneSelf {
				mark(r)
			}
		}
	}
	markRange(0xff01, 0xff5e)
	markRange(0xfe50, 0xfe6b)
	markRange(0xfb00, 0xfb06)
	return m
}

func isPureBase64Mask(mask *[4]uint64) bool {
	const b64M0 = (uint64(0x3ff) << '0') | (1 << '+') | (1 << '-') | (1 << '/') | (1 << '=')
	const b64M1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64))
	return (mask[0]&^b64M0)|(mask[1]&^b64M1)|mask[2]|mask[3] == 0
}

func scalarMaskToBehCode(lo uint64) int32 {
	switch {
	case lo&(1<<vecplan.SignalWebShell) != 0:
		return scalarBehServerScript | structFlagRequireScalarVec
	case lo&(1<<vecplan.SignalDeser) != 0:
		return scalarBehDeserialization | structFlagRequireScalarVec
	case lo&(1<<vecplan.SignalXXE) != 0:
		return scalarBehExternalEntity | structFlagRequireScalarVec | structFlagRequireNoProse
	case lo&(1<<vecplan.SignalCMD) != 0:
		return scalarBehCommand
	case lo&(1<<vecplan.SignalSQL) != 0:
		return scalarBehSQL
	case lo&(1<<vecplan.SignalXSS) != 0:
		return scalarBehActiveMarkup | structFlagRequireScalarVec
	case lo&(1<<vecplan.SignalSSTI) != 0:
		return scalarBehTemplateProbe | structFlagRequireScalarVec | structFlagRequireNoProse
	case lo&(1<<vecplan.SignalSSRF) != 0:
		return scalarBehSSRF
	case lo&(1<<vecplan.SignalPath) != 0:
		return scalarBehSystemPath
	case lo&(1<<vecplan.SignalUpload) != 0:
		return scalarBehFileUpload | structFlagNotPath | structFlagNotHeader | structFlagRequireScalarVec
	case lo&(1<<vecplan.SignalCRLF) != 0:
		return scalarBehHeaderBoundary | structFlagNotOpaqueBody
	case lo&(1<<vecplan.SignalLDAP) != 0:
		return scalarBehQueryOperator | structFlagNotOpaqueBody | structFlagNotHeader | structFlagNotPath | structFlagRequireScalarVec
	}
	return 0
}

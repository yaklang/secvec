//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// Pure single-pass C99 passive cold-proof gate bits (packed into the same
// 64-bit passive flag word as fieldLexMask & httpScalarProofMask via ObserveMasks).
// Never alters ZeroDecisionEffects and eliminates Go-side rescans on benign fields.
const (
	cgBitConfigDir = iota
	cgBitWebConfig
	cgBitUploadExcerpt
	cgBitArchive
	cgBitArrow
	cgBitCSSOverlay
	cgBitFilterScalar
	cgBitReqRecord
	cgBitViewState
	cgBitHeaderDecl
	cgBitPctAmp
	cgBitFactoryTail
	cgBitWireYAML
	cgBitWireMagic
	cgBitPHPObj
)

var fieldColdGateMask = func() *ragel.LiteralMask {
	var spec []ragel.LiteralBit
	add := func(bit int, terms ...string) {
		for _, t := range terms {
			spec = append(spec, ragel.LiteralBit{Bit: bit, Text: t})
		}
	}
	add(cgBitConfigDir,
		"php_value", "php_admin_value", "php_flag", "php_admin_flag",
		"sethandler", "forcetype", "addhandler", "addtype",
		"options", "errordocument",
		"setenv", "setenvif", "setenvifnocase",
		"rewritemap", "rewriterule",
		"auto_prepend_file", "auto_append_file", "allow_url_include",
	)
	add(cgBitWebConfig, "<configuration>", "web.config")
	add(cgBitUploadExcerpt,
		"content-disposition:", "filename*=", "filename*0", "boundary=",
		"filename=", "filename:",
		"mkcol /", "move /", "copy /", "proppatch /",
		"x-upload-path:", "x-target-path:", "x-file-name:", `"upload_dir"`, `"target_dir"`,
	)
	add(cgBitArchive, "pk\x03\x04", "pk\x01\x02", "ustar", "linkname=")
	add(cgBitArrow, "exposeinmainworld(", ".on(", ".handle(")
	add(cgBitCSSOverlay, "opacity")
	add(cgBitFilterScalar,
		`eval "return `, `eval 'return `, "redis.call(", "evalsha ",
		"script load ", "'; return ", "' || '1'=='1", "' || 1==1",
	)
	add(cgBitReqRecord,
		"get ", "head ", "post ", "put ", "delete ", "patch ", "options ",
		"move ", "copy ", "propfind ", "mkcol ", "trace ", "connect ",
		":method", "http/0.9",
		"transfer-encoding:", "content-length:", "authorization:", "destination:",
		"content-disposition:",
		"x-original-url:", "x-rewrite-url:", "x-forwarded-user:",
		"x-custom-ip-authorization:", "x-remote-user:", "x-authenticated-user:",
		"x-http-method-override:", "x-method-override:", "x-original-method:",
		"x-forwarded-host:",
	)
	add(cgBitViewState, "/wep", "/wey")
	add(cgBitHeaderDecl,
		"set-cookie", "location", "content-length", "transfer-encoding",
		"x-injected", "x-xss-protection", "access-control-allow-origin",
		"content-security-policy", "strict-transport-security", "www-authenticate",
		"content-type", "host", "x-forwarded-for", "x-forwarded-host", "x-real-ip",
		"cache-control", "refresh", "content-disposition", "authorization",
		"\nx-", "\rx-", "\xe2\x80\xa8x-", "\xe2\x80\xa9x-",
	)
	add(cgBitPctAmp, "%26")
	// The remaining prototype alternatives are already covered by
	// lexObjTmplDanger. Only long terms (16+ bytes) are added here.
	add(cgBitFactoryTail, "prototype.pollut", "javax.naming.initialcontext",
		"java.lang.runtime", "scriptenginemanager", "javax.el.elprocessor")
	add(cgBitWireYAML, "!!", "!ruby/")
	add(cgBitWireMagic, "eyj", "ro0ab", "h4si", "ejx", "tzo", "yto", "gasv", "bah")
	add(cgBitPHPObj,
		"o:0", "o:1", "o:2", "o:3", "o:4", "o:5", "o:6", "o:7", "o:8", "o:9", "o:+",
		"c:0", "c:1", "c:2", "c:3", "c:4", "c:5", "c:6", "c:7", "c:8", "c:9", "c:+",
	)
	m, err := ragel.CompileLiteralMask(spec)
	if err != nil {
		panic(err)
	}
	return m
}()

var fieldWireGateMask = vecplan.RecordTerms()

var (
	httpPathAttrSplitTokens      = []string{`"; filename=`, `'; filename=`, `";filename=`, `';filename=`, "%22%3b%20filename%3d", "%22%3bfilename%3d"}
	httpPathMultibyteQuoteTokens = []string{"%bf%27", "%df%27", "%aa%27", "%bf'", "%df'", "\xbf'", "\xdf'"}
	httpPathPaddedDotTokens      = []string{" .", "\t.", "%20.", "%09."}
	httpPathNulEscTokens         = []string{"%00", "%2500", `\u0000`}
	httpPathSyntaxMask           = func() *ragel.LiteralMask {
		m, err := ragel.CompilePathSyntaxMask(
			[]string{"::$data", ":$data", "::$index_allocation"},
			httpPathNulEscTokens,
			httpPathAttrSplitTokens,
			httpPathMultibyteQuoteTokens,
			httpPathPaddedDotTokens,
		)
		if err != nil {
			panic(err)
		}
		return m
	}()
)

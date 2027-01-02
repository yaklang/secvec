//go:build minirehs_regions

package vecplan

import "github.com/yaklang/minirehs/ragel"

func LineDeclarations() *ragel.DeclarationPlan   { return linePlan }
func ConfigDeclarations() *ragel.DeclarationPlan { return configPlan }
func StyleDeclarations() *ragel.DeclarationPlan  { return stylePlan }

func compileDeclarations(s ragel.DeclarationSpec) *ragel.DeclarationPlan {
	p, e := ragel.CompileDeclarations(s)
	if e != nil {
		panic(e)
	}
	return p
}

// The fourth key class carries the extension-token grammar. It does not
// consume a duplicate-key slot. Conflict checks require exact values.
var (
	linePlan = compileDeclarations(ragel.DeclarationSpec{
		Block: *headerDeclarations, FirstLine: true, StrongKeys: 1 << 3, ConflictKeys: 1 << 2,
	})
	configPlan         = compileDeclarations(ragel.DeclarationSpec{Block: *directiveDeclarations})
	stylePlan          = compileDeclarations(ragel.DeclarationSpec{Block: *stylePairs})
	headerDeclarations = func() *ragel.DeclBlockSpec {
		keys, err := ragel.CompileASCIIClassifier([]string{
			`(?i:set-cookie|location|content-length|transfer-encoding|x-injected|x-xss-protection|access-control-allow-origin|content-security-policy|strict-transport-security|www-authenticate)`,
			`(?i:content-type|host|x-forwarded-for|x-forwarded-host|x-real-ip|cache-control|refresh|content-disposition)`,
			`(?i:authorization)`,
			"(?i:x-[a-z0-9-]{1,46})",
		}, 512)
		if err != nil {
			panic(err)
		}
		line1Pfx, err := ragel.CompileASCIIClassifier([]string{
			`(?i:http|get|post|put|delete|filename|rule|alert)`,
		}, 256)
		if err != nil {
			panic(err)
		}
		return &ragel.DeclBlockSpec{
			MaxBytes:        4096,
			Delim:           ':',
			KeyClassifier:   keys,
			LinePrefixClass: line1Pfx,
			PairRules: []ragel.DeclPairRule{
				{KeyBits: 1 << 0, ValMaskIdx: -1, RequireAfterLine: true, OutBit: 0},                         // strong header after any break
				{KeyBits: 1 << 1, ValMaskIdx: -1, RequireAfterLine: true, RequireStrongSep: true, OutBit: 1}, // tier-2 header after CRLF/U+2028
			},
		}
	}()

	directiveDeclarations = func() *ragel.DeclBlockSpec {
		keys, err := ragel.CompileASCIIClassifier([]string{
			`(?i:php_value|php_admin_value|php_flag|php_admin_flag)`,
			`(?i:sethandler|forcetype|addhandler|addtype)`,
			`(?i:options)`,
			`(?i:errordocument)`,
			`(?i:setenv|setenvif|setenvifnocase)`,
			`(?i:rewritemap|rewriterule)`,
			`(?i:auto_prepend_file|auto_append_file|allow_url_include)`,
		}, 512)
		if err != nil {
			panic(err)
		}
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
		offVals, err := ragel.CompileASCIIClassifier([]string{
			`(?i:off|none|0|false|null|""|'')`,
		}, 128)
		if err != nil {
			panic(err)
		}
		return &ragel.DeclBlockSpec{
			MaxBytes:        2048,
			Delim:           ' ',
			AllowEqFallback: true,
			KeyClassifier:   keys,
			ValClassifier:   offVals,
			ValMasks: [4]*ragel.LiteralMask{
				0: mustMask("auto_prepend_file", "auto_append_file", "allow_url_include", "open_basedir", "include_path"),
				1: mustMask("application/x-httpd-php", "x-httpd-php", "application/x-php", "application/x-httpd-lsphp", "application/x-httpd-cgi", "cgi-script", "php-script"),
				2: mustMask("+execcgi", "execcgi", "+includes"),
				3: mustMask("/uploads/", "/upload/", "/media/", "/tmp/", "redirect_status", "x-bypass", "x-admin", "ld_preload", "txt:", "prg:", ".php", ".phtml", ".cgi", ".jsp", ".asp", "x-httpd-php", "h=", "t="),
			},
			PairRules: []ragel.DeclPairRule{
				{KeyBits: 1 << 0, ValMaskIdx: 0, OutBit: 0},
				{KeyBits: 1 << 1, ValMaskIdx: 1, OutBit: 1},
				{KeyBits: 1 << 2, ValMaskIdx: 2, OutBit: 2},
				{KeyBits: (1 << 3) | (1 << 4) | (1 << 5), ValMaskIdx: 3, OutBit: 3},
				{KeyBits: 1 << 6, RejectValBits: 1 << 0, ValMaskIdx: -1, OutBit: 4},
			},
		}
	}()
)

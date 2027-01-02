//go:build minirehs_regions

package vecplan

import "github.com/yaklang/minirehs/ragel"

// FieldTransportLimit is the maximum physical size of a transport spelling.
const FieldTransportLimit = 49152

// DocumentTerms selects the same passive dictionaries on the wire,
// the normalized track and an escaped string. Only the role-specific
// consumers decide what their presence or absence means.
type DocumentTerms struct {
	ServerConfig, UploadExcerpt, RuleDocument *ragel.LiteralMask
	Script, ProjectConfig, ActiveMarkup       *ragel.LiteralMask
}

func (d DocumentTerms) Declare(b *ragel.Builder, lexicon *ragel.LiteralMask, form *ragel.PercentPlan, sourceLimit int) error {
	if err := b.ObservePercentMasks(form, sourceLimit, d.ActiveMarkup); err != nil {
		return err
	}
	if err := b.ObserveJSONMasks(16384, lexicon, d.ServerConfig, d.UploadExcerpt, d.RuleDocument, d.Script, d.ProjectConfig, d.ActiveMarkup); err != nil {
		return err
	}
	return b.ObservePrintableTokens(ragel.RawView, ragel.FormView, ragel.JSONView)
}

func Documents() DocumentTerms {
	return DocumentTerms{
		ServerConfig:  httpWebConfigMask,
		UploadExcerpt: httpUploadExcerptMask,
		RuleDocument:  httpRuleDocExcludeMask,
		Script:        jsExprRequiredMask,
		ProjectConfig: jsonCfgRequiredMask,
		ActiveMarkup:  httpHTMLExampleRejectMask,
	}
}

var httpWebConfigMask = func() *ragel.LiteralMask {
	var spec []ragel.LiteralBit
	add := func(bit int, terms ...string) {
		for _, t := range terms {
			spec = append(spec, ragel.LiteralBit{Bit: bit, Text: t})
		}
	}
	// Bit 0: web.config container
	add(0, "<configuration>", "web.config")
	// Bit 1: web.config section
	add(1, "<system.webserver", "<system.web>", "<connectionstrings>", "<httphandlers", "<handlers")
	// Bit 2: dangerous IIS handler/module/validation/rewrite/credential directives
	add(2,
		"scriptprocessor=", "isapimodule", "handlerfactory", "simplehandler", "pagehandlerfactory",
		"accesspolicy=", `debug="true"`, `validaterequest="false"`,
		`path="*.jpg"`, `path="*.png"`, `path="*.gif"`, `path="*.txt"`, `path="*"`,
		"<modules>", "response_server", `type="rewrite"`, "connectionstring=",
	)
	m, err := ragel.CompileLiteralMask(spec)
	if err != nil {
		panic(err)
	}
	return m
}()

var httpUploadExcerptMask = func() *ragel.LiteralMask {
	var spec []ragel.LiteralBit
	add := func(bit int, terms ...string) {
		for _, t := range terms {
			spec = append(spec, ragel.LiteralBit{Bit: bit, Text: t})
		}
	}
	// Bit 0: multipart / upload part envelope markers
	add(0, "content-disposition:", "filename*=", "filename*0", "boundary=")
	// Bit 1: filename= marker
	add(1, "filename=", "filename:")
	// Bit 2: dangerous script/exec filename extensions or traversal inside upload excerpt
	add(2,
		".php", ".phtml", ".php3", ".php5", ".php7", ".phar", ".pht",
		".jsp", ".jspx", ".jspf", ".asp", ".aspx", ".ashx", ".asmx", ".asax",
		".cgi", ".pl", ".sh", ".cfm", ".cfc", ".war", ".htaccess", ".user.ini", "web.config",
		"../", `..\`, "%2e%2e/", "/etc/",
	)
	// Bit 3: executable MIME types or framing conflict markers
	add(3,
		"application/x-httpd-php", "x-httpd-php", "application/x-php", "application/x-sh",
		"application/x-shellscript", "application/x-executable", "application/x-msdownload",
		"transfer-encoding: chunked", ":\r\n filename", ";\r\n filename", ";\n filename", ";\r\n\tfilename",
	)
	// Bit 4: WebDAV / upload directory override
	add(4, "mkcol /", "move /", "copy /", "proppatch /", "x-upload-path:", "x-target-path:", "x-file-name:", `"upload_dir"`, `"target_dir"`)
	m, err := ragel.CompileLiteralMask(spec)
	if err != nil {
		panic(err)
	}
	return m
}()

var httpRuleDocExcludeMask = func() *ragel.LiteralMask {
	m, err := ragel.CompileLiteralMask([]ragel.LiteralBit{
		{Bit: 0, Text: "/opt/demo/calendar.inc"}, {Bit: 0, Text: "/opt/locale/calendar.inc"},
		{Bit: 0, Text: "calendar.cgi"}, {Bit: 0, Text: "calendar.jsp"},
		{Bit: 1, Text: "alert tcp "}, {Bit: 1, Text: "# snort "}, {Bit: 1, Text: "# threat intelligence "},
	})
	if err != nil {
		panic(err)
	}
	return m
}()

var jsExprRequiredMask = func() *ragel.LiteralMask {
	m, err := ragel.CompileLiteralMask([]ragel.LiteralBit{
		{Bit: 0, Text: "=>"},
		{Bit: 0, Text: "get __proto__("},
		{Bit: 0, Text: "set __proto__("},
	})
	if err != nil {
		panic(err)
	}
	return m
}()

var jsonCfgRequiredMask = func() *ragel.LiteralMask {
	m, err := ragel.CompileLiteralMask([]ragel.LiteralBit{
		{Bit: 0, Text: `"extends"`},
		{Bit: 1, Text: "tsconfig"},
		{Bit: 2, Text: ".json"},
		{Bit: 3, Text: `"include"`},
		{Bit: 3, Text: `"exclude"`},
		{Bit: 3, Text: `"compileroptions"`},
		{Bit: 3, Text: `"references"`},
	})
	if err != nil {
		panic(err)
	}
	return m
}()

var httpHTMLExampleRejectMask = func() *ragel.LiteralMask {
	m, err := ragel.CompileLiteralMask([]ragel.LiteralBit{
		{Bit: 0, Text: "<svg"}, {Bit: 0, Text: "<iframe"}, {Bit: 0, Text: "<img"},
		{Bit: 0, Text: "<embed"}, {Bit: 0, Text: "<object"}, {Bit: 0, Text: "<applet"},
		{Bit: 0, Text: "<style"}, {Bit: 0, Text: "<video"}, {Bit: 0, Text: "<audio"},
		{Bit: 0, Text: "<math"}, {Bit: 0, Text: "<details"}, {Bit: 0, Text: "<marquee"},
		{Bit: 0, Text: "<base"}, {Bit: 0, Text: "<!entity"}, {Bit: 0, Text: "<![cdata["},
		{Bit: 0, Text: "javascript:"}, {Bit: 0, Text: "vbscript:"}, {Bit: 0, Text: "data:text/html"},
	})
	if err != nil {
		panic(err)
	}
	return m
}()

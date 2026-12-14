//go:build minirehs_regions

package offline

import (
	"errors"
	"flag"

	"github.com/yaklang/minirehs/ragel"
)

// StructureLimits overrides per-track limits in both offline replay
// and throughput tests. Zero keeps the selected mode's default.
type StructureLimits struct {
	Bytes             int                  `json:"max_bytes"`
	Tokens            int                  `json:"max_tokens"`
	Depth             int                  `json:"max_depth"`
	InnerLanguages    ragel.SyntaxLanguage `json:"inner_languages,omitempty"`
	CookiePercent     bool                 `json:"cookie_percent,omitempty"`
	XMLAttributes     bool                 `json:"xml_attributes,omitempty"`
	XMLContent        bool                 `json:"xml_content,omitempty"`
	SQLRelations      bool                 `json:"sql_relations,omitempty"`
	HTMLAttributes    bool                 `json:"html_attributes,omitempty"`
	ResourceRelations bool                 `json:"resource_relations,omitempty"`
}

func (s *StructureLimits) Bind(f *flag.FlagSet) {
	f.IntVar(&s.Bytes, "structure-bytes", 0, "optional syntax byte budget per track")
	f.IntVar(&s.Tokens, "structure-tokens", 0, "optional syntax token budget per track")
	f.IntVar(&s.Depth, "structure-depth", 0, "optional syntax nesting budget per track")
	BindInnerLanguages(f, &s.InnerLanguages)
	f.BoolVar(&s.CookiePercent, "cookie-percent", false, "observe one optional percent decoding of HTTP cookie values (literal plus)")
	f.BoolVar(&s.XMLAttributes, "xml-attributes", false, "observe quoted attributes inside explicit HTTP XML bodies with -inner-languages")
	f.BoolVar(&s.XMLContent, "xml-content", false, "observe named text leaves and CDATA inside explicit HTTP XML bodies")
	f.BoolVar(&s.SQLRelations, "sql-relations", false, "observe SQL operand, operator and connector ranges on the field view")
	f.BoolVar(&s.HTMLAttributes, "html-attributes", false, "link valued HTML attributes, opening tags and embedded calls on the field view")
	f.BoolVar(&s.ResourceRelations, "resource-relations", false, "link resource references to HTML and CSS owners on the field view")
}

func (s StructureLimits) Track() ragel.SyntaxOptions {
	return ragel.SyntaxOptions{Languages: ragel.SyntaxAll, InnerLanguages: s.InnerLanguages, XMLAttributes: s.XMLAttributes,
		XMLContent: s.XMLContent, SQLRelations: s.SQLRelations, HTMLAttributes: s.HTMLAttributes,
		ResourceRelations: s.ResourceRelations,
		IncludeBase64:     true, MaxBytes: s.Bytes, MaxTokens: s.Tokens, MaxDepth: s.Depth}
}

func (s StructureLimits) Check(enabled bool) error {
	if s == (StructureLimits{}) {
		return nil
	}
	if !enabled {
		return errors.New("syntax limits require an active structure mode")
	}
	if s.XMLAttributes && s.InnerLanguages == 0 {
		return errors.New("XML attributes require inner language observation")
	}
	_, err := ragel.NewSyntaxState(s.Track(), nil)
	return err
}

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
	Bytes          int                  `json:"max_bytes"`
	Tokens         int                  `json:"max_tokens"`
	Depth          int                  `json:"max_depth"`
	InnerLanguages ragel.SyntaxLanguage `json:"inner_languages,omitempty"`
	CookiePercent  bool                 `json:"cookie_percent,omitempty"`
}

func (s *StructureLimits) Bind(f *flag.FlagSet) {
	f.IntVar(&s.Bytes, "structure-bytes", 0, "optional syntax byte budget per track")
	f.IntVar(&s.Tokens, "structure-tokens", 0, "optional syntax token budget per track")
	f.IntVar(&s.Depth, "structure-depth", 0, "optional syntax nesting budget per track")
	BindInnerLanguages(f, &s.InnerLanguages)
	f.BoolVar(&s.CookiePercent, "cookie-percent", false, "observe one optional percent decoding of HTTP cookie values (literal plus)")
}

func (s StructureLimits) Track() ragel.SyntaxOptions {
	return ragel.SyntaxOptions{Languages: ragel.SyntaxAll, InnerLanguages: s.InnerLanguages, IncludeBase64: true, MaxBytes: s.Bytes, MaxTokens: s.Tokens, MaxDepth: s.Depth}
}

func (s StructureLimits) Check(enabled bool) error {
	if s == (StructureLimits{}) {
		return nil
	}
	if !enabled {
		return errors.New("syntax limits require an active structure mode")
	}
	_, err := ragel.NewSyntaxState(s.Track(), nil)
	return err
}

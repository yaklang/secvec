package offline

import (
	"flag"
	"fmt"
	"strings"

	"github.com/yaklang/minirehs/ragel"
)

// SyntaxNames lists the language bits in their serialized order.
func SyntaxNames() [7]string {
	return [7]string{"sql", "html", "javascript", "css", "xml", "json", "promql"}
}

func ParseLanguages(arg string) (ragel.SyntaxLanguage, error) {
	if arg == "all" {
		return ragel.SyntaxAll, nil
	}
	var mask ragel.SyntaxLanguage
	for _, x := range strings.Split(arg, ",") {
		var bit ragel.SyntaxLanguage
		for i, name := range SyntaxNames() {
			if name == x {
				bit = 1 << i
				break
			}
		}
		if bit == 0 || mask&bit != 0 {
			return 0, fmt.Errorf("invalid language %q", x)
		}
		mask |= bit
	}
	return mask, nil
}

func BindInnerLanguages(f *flag.FlagSet, dst *ragel.SyntaxLanguage) {
	f.Func("inner-languages", "optional grammars inside containers (all or comma-separated names)", func(arg string) error {
		mask, err := ParseLanguages(arg)
		if err == nil {
			*dst = mask
		}
		return err
	})
}

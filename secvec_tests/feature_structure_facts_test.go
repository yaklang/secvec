//go:build minirehs_regions

package secvec_tests

import (
	"github.com/yaklang/minirehs/ragel"
)

func detachedStructureOptions() ragel.SyntaxOptions {
	return ragel.SyntaxOptions{Languages: ragel.SyntaxAll, IncludeBase64: true, Field: ragel.FieldForm, InnerLanguages: ragel.SyntaxAll,
		XMLAttributes: true, XMLContent: true, HTMLAttributes: true, ResourceRelations: true, MarkupRelations: true, JavaScriptRelations: true,
		SQLRelations: true, Sequence: true, FieldProfile: true, FieldAlternatives: ragel.AllFieldEncodings, FieldGrams: true, Footprint: true, MaxFieldEdits: 256}
}

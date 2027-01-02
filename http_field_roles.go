//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
)

// Compile-time FieldRole assignments passed to RegionScanner.SetNextFieldRole.
// Role 0 (roleDefault) is reserved for standalone non-HTTP Program.ScanStream.
const (
	roleDefault ragel.FieldRole = iota
	roleIdentifier
	roleIdentifierBody
	rolePath
	roleHeaderUA
	roleHeaderAccept
	roleHeaderAcceptLang
	roleHeaderETag
	roleHeaderClientHint
	roleHeaderReferer
	roleHeaderStd
	roleHeaderStdFetch
	roleHeaderAuth
	roleHeaderCustom
	roleCookieVal
	roleCookiePair
	roleMultipartFilename
	roleQueryVal
	roleFormVal
	roleFormPair
	roleJSONVal
	roleOpaqueBody
)

//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
)

// HTTPBehavior identifies a combination of syntax on a single field and
// track. A zero value means that no independent behavior was confirmed.
type HTTPBehavior uint8

const (
	HTTPBehaviorCallback HTTPBehavior = iota + 1
	HTTPBehaviorCommand
	HTTPBehaviorTemplateProbe
	HTTPBehaviorSQL
	HTTPBehaviorExternalEntity
	HTTPBehaviorSystemPath
	HTTPBehaviorActiveMarkup
	HTTPBehaviorServerScript
	// HTTPBehaviorPromptDirective identifies an instruction scoped to
	// an explicit prompt field or user message. It is observation-only.
	HTTPBehaviorPromptDirective
	// HTTPBehaviorDeserialization identifies format-verified binary, bytecode,
	// polymorphic-type, or Phar-archive deserialization payloads.
	HTTPBehaviorDeserialization
	// HTTPBehaviorSSRF identifies parser-differential URL authority or internal/cloud
	// metadata server-side request forgery targets.
	HTTPBehaviorSSRF
	// HTTPBehaviorTrustHeaderPoison identifies spoofed, obfuscated, conflicting,
	// or payload-injected proxy client-IP, Host, and routing override headers.
	HTTPBehaviorTrustHeaderPoison
	// HTTPBehaviorSmuggling identifies dual-view HTTP/1.x CL/TE desynchronization,
	// obfuscated transfer framing, forbidden chunk trailers, or embedded request lines.
	HTTPBehaviorSmuggling
	// HTTPBehaviorDomainViolation identifies high-certainty violation of a route
	// parameter's learned business semantic domain lattice.
	HTTPBehaviorDomainViolation
	// HTTPBehaviorAuthTamper identifies corroborated token tampering.
	HTTPBehaviorAuthTamper
	// HTTPBehaviorOpenRedirect confirms a navigation target with an
	// authority or scheme ambiguity. It is observation-only.
	HTTPBehaviorOpenRedirect
	// HTTPBehaviorQueryOperator identifies a complete query-language
	// operation or a directory filter breakout. It is observation-only.
	HTTPBehaviorQueryOperator

	// HTTPBehaviorHeaderBoundary is a header transition in a single
	// parameter. It makes no assertion about the outer wire framing.
	HTTPBehaviorHeaderBoundary

	// HTTPBehaviorJSONParser identifies parser-differential JSON structures.
	// It is observation-only.
	HTTPBehaviorJSONParser

	// HTTPBehaviorFileUpload confirms a spoofed executable filename,
	// server-side upload configuration hijack, or disguised file upload.
	// It is observation-only.
	HTTPBehaviorFileUpload

	// HTTPBehaviorHPP identifies parameter-pollution container, separator,
	// or authority conflicts. It is observation-only.
	HTTPBehaviorHPP

	// HTTPBehaviorEmbeddedSmuggling identifies protocol framing or desync
	// conflicts inside a field record. It is observation-only.
	HTTPBehaviorEmbeddedSmuggling

	// HTTPBehaviorPromptInjection identifies instruction-override, role-delimiter
	// spoofing, system-prompt extraction, or agent-tool hijack payloads across any field.
	HTTPBehaviorPromptInjection

	// HTTPBehaviorDLPSecretPII identifies format- and checksum-verified private keys,
	// live API/cloud secrets, cleartext credential DSNs, or regulated PII records.
	HTTPBehaviorDLPSecretPII

	httpBehaviorMax = HTTPBehaviorDLPSecretPII
)

// MaxHTTPBehavior returns the highest defined HTTPBehavior ordinal for closed-schema telemetry.
func MaxHTTPBehavior() HTTPBehavior { return httpBehaviorMax }

// HTTPBehaviorEvidence is a copyable audit record. Index is the zero-based
// input field index, like HTTPRegion.Index. Its field may be outside top-K.
// No user-supplied names, values or pointers are retained.
type HTTPBehaviorEvidence struct {
	Kind     HTTPBehavior
	Track    ragel.TrackKind
	Index    int
	Location ParamLocation
}

var nonCleanCookieTildeB64Mask0, nonCleanCookieTildeB64Mask1 = func() (uint64, uint64) {
	var m0, m1 uint64 = ^uint64(0), ^uint64(0)
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-~"
	for i := 0; i < len(alpha); i++ {
		c := alpha[i]
		if c < 64 {
			m0 &^= uint64(1) << c
		} else {
			m1 &^= uint64(1) << (c - 64)
		}
	}
	return m0, m1
}()

func (p scalarProof) behavior() HTTPBehavior {
	switch p.family {
	case ClassSSTI, ClassJNDI:
		return HTTPBehaviorTemplateProbe
	case ClassSQLi:
		return HTTPBehaviorSQL
	case ClassCMDi:
		return HTTPBehaviorCommand
	case ClassXSS:
		return HTTPBehaviorActiveMarkup
	case ClassAuthTamper:
		return HTTPBehaviorAuthTamper
	case ClassSSRF:
		return HTTPBehaviorSSRF
	case ClassOpenRedirect:
		return HTTPBehaviorOpenRedirect
	case ClassCRLF:
		return HTTPBehaviorHeaderBoundary
	case ClassNoSQLiLDAPi:
		return HTTPBehaviorQueryOperator
	case ClassPathTraversal:
		return HTTPBehaviorSystemPath
	case ClassCodeWebShell:
		return HTTPBehaviorServerScript
	case ClassFileUpload:
		return HTTPBehaviorFileUpload
	case ClassJSONParser:
		return HTTPBehaviorJSONParser
	case ClassHPP:
		return HTTPBehaviorHPP
	case ClassDeserialization:
		return HTTPBehaviorDeserialization
	case ClassXXE:
		return HTTPBehaviorExternalEntity
	case ClassHTTPSmuggling:
		return HTTPBehaviorEmbeddedSmuggling
	case ClassPromptInjection:
		return HTTPBehaviorPromptInjection
	case ClassDLPSecretPII:
		return HTTPBehaviorDLPSecretPII
	}
	return 0
}

package vecplan

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// The vocabulary, script ranges and evidence thresholds are policy.
// Label boundaries, port syntax and ACE decoding belong to the host plan.
const (
	DomainInterior = 1 << iota
	DomainPrefix
	DomainACE
	DomainServiceIO
	DomainIO
	DomainServiceME
	DomainME
	DomainPrivate
	DomainMetadata
	DomainGoog
)

const (
	LatinLabel = iota
	GreekOrCyrillicLabel
)

var destinationHost = func() *ragel.HostPlan {
	p, err := ragel.CompileHostPlan(ragel.HostSpec{
		Labels: []string{
			"(?i:com|net|org|edu|gov|example)",
			"(?i:example-.+)",
			"(?i:xn--..+)",
			"(?i:nip|sslip|xip)", "(?i:io)",
			"(?i:localtest|lvh|vcap)", "(?i:me)",
			"(?i:localhost|local|internal)", "(?i:metadata)", "(?i:goog)",
		},
		Decoded: []ragel.HostRuneRange{
			{Lo: 'a', Hi: 'z', Bit: LatinLabel}, {Lo: 'A', Hi: 'Z', Bit: LatinLabel},
			{Lo: 0xc0, Hi: 0x24f, Bit: LatinLabel}, {Lo: 0x1e00, Hi: 0x1eff, Bit: LatinLabel},
			{Lo: 0x370, Hi: 0x3ff, Bit: GreekOrCyrillicLabel}, {Lo: 0x400, Hi: 0x52f, Bit: GreekOrCyrillicLabel},
		},
	})
	if err != nil {
		panic(err)
	}
	return p
}()

var extensionForms = fieldplan.CompileWireForms(fieldplan.ExecExtensions, fieldplan.AlternateExtensions, fieldplan.PrimaryExtensions, fieldplan.TailExtensions, fieldplan.MediaExtensions, "(?i:phar)", "(?i:asp|aspx|ashx|asmx)", "(?i:exe|war|dll|bat|cmd|msi)", "(?i:htaccess|inc)", "(?i:jspx)", "(?i:jsp)")

const (
	ReferenceWeb uint64 = 1 << iota
	ReferenceCommand
	ReferenceTransfer
	ReferenceService
	ReferenceSocket
	ReferenceFile
)

var destinationSyntax = func() *ragel.ReferencePlan {
	query, err := ragel.CompileLiteralMask([]ragel.LiteralBit{
		{Bit: 0, Text: "#intent;"},
		{Bit: 1, Text: "--"}, {Bit: 1, Text: "; "},
	})
	if err != nil {
		panic(err)
	}
	p, err := ragel.CompileReferencePlan(ragel.ReferenceSpec{
		Schemes: []string{
			"(?i:https?)",
			"(?i:dict|gopher)",
			"(?i:ftp|sftp|tftp|smb)",
			"(?i:ldaps?|rmi|netdoc|redis|mysql|postgresql|mongodb)",
			"(?i:unix|http\\+unix)",
			"(?i:file)",
		},
		Tolerant: ReferenceWeb, Host: destinationHost, Query: query, MaxSeparators: 12, MaxAuthority: 384,
		Separators: "／＼∕⁄⧸",
		Components: &ragel.ReferenceComponents{
			Schemes: ReferenceWeb,
			Terms: fieldplan.CompileFieldLiterals([]ragel.LiteralBit{
				{Text: ".."}, {Text: ";."}, {Text: "models:/"}, {Text: "artifact_uri="},
			}),
			Extension: extensionForms,
			PercentBytes: [4]uint64{
				1<<' ' | 1<<',' | 1<<':' | 1<<';' | 1<<'/' | 1<<'?' | 1<<'=' | 1<<'&' | 1<<'+',
				1 << ('|' & 63),
			},
		},
	})
	if err != nil {
		panic(err)
	}
	return p
}()

// DestinationSyntax and DestinationHost share the same scheme and label
// vocabulary across standalone declarations and committed output views.
func DestinationSyntax() *ragel.ReferencePlan { return destinationSyntax }
func DestinationHost() *ragel.HostPlan        { return destinationHost }
func ExtensionForms() *ragel.ASCIIClassifier  { return extensionForms }

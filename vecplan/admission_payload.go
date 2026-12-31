//go:build minirehs_regions

package vecplan

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
	"strings"
)

// Field text permits Unicode and layout whitespace. The compact scalar
// alphabet remains independent, since it cannot certify that spelling.
var textTransfers = func() *ragel.TransferPlan {
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	p, err := ragel.CompileTransferPlan(ragel.TransferSpec{KeyFirst: alpha, KeyRest: alpha + "_0123456789", MaxName: 24, MinAssigned: 7, MaxPercent: 258, MaxBase64: 344, Reject: fieldplan.PercentDecoders().Controls})
	if err != nil {
		panic(err)
	}
	return p
}()

func TextTransfers() *ragel.TransferPlan { return textTransfers }

// A bare alphabetic word can use the short-word proof only outside the
// reserved key-head alphabet. A qualified or separated key cannot.
func memberInitials() string {
	var heads strings.Builder
	for _, term := range fieldplan.PrototypeTerms() {
		heads.WriteByte(term[0])
	}
	return "(?i:[" + heads.String() + "][a-z]*)"
}

var fieldAdmissionForms = fieldplan.CompileWireForms(
	"[+-]?[0-9]{1,24}",
	"(?:[+-]?[0-9]{1,24}|-?[0-9]{1,18}[.][0-9]{1,8})",
	"[a-zA-Z_][a-zA-Z_0-9-]*(?:[.][a-zA-Z0-9_-]+)*",
	"[a-zA-Z]+_[a-zA-Z0-9_]+", "[a-zA-Z]+", memberInitials(),
)

const (
	IntegerField uint64 = 1 << iota
	DecimalField
	IdentifierField
	PathIdentifier
	PlainWord
	PossibleMember
)

var admissionSyntax = CompileAdmissionText(AdmissionLabel, fieldAdmissionForms)

func FieldAdmission() *ragel.TextPlan { return admissionSyntax }

var telemetryTokens = fieldplan.CompileWireForms("[a-zA-Z][a-zA-Z_0-9]*=[a-zA-Z0-9_.-]+(?:[&:][a-zA-Z][a-zA-Z_0-9]*=[a-zA-Z0-9_.-]+)+")
var telemetry = CompileAdmissionText(AdmissionRecord, telemetryTokens)

func TelemetryFields() *ragel.TextPlan { return telemetry }

var labelContent = CompileAdmissionText(AdmissionLabel, fieldplan.CompileWireForms(
	"[\\t ]*\\{[^{}]+\\}[\\t ]*", "[\\t ]*\\[[^\\[\\]]+\\][\\t ]*",
))

func LabelContent() *ragel.TextPlan { return labelContent }

// Label signatures are scoped to one case-preserving spelling. Escaped
// padding follows literal padding, never the reverse. These shapes are
// independent of identifier n-grams, which have a separate consumer.
const (
	LabelDomain uint64 = 1 << iota
	LabelPadded
	LabelSigned
	LabelParameter
	LabelFragment
	LabelScale
	LabelReserved
	LabelAccepted = LabelDomain | LabelPadded | LabelSigned | LabelParameter | LabelFragment | LabelScale
)

var labelShapes = CompileAdmissionText(AdmissionLabel, fieldplan.CompileBoundedWireForms(1024,
	"[a-z][a-z0-9-]*(?:[.][a-z][a-z0-9-]*)*[.][a-z]{2,12}",
	"[A-Z][A-Z0-9]*[.][0-9]+[.](?:[a-zA-Z0-9_/+-]|%2[bBfF])+={0,2}(?:%3[dD]){0,2}[.][0-9]{10,13}",
	"[A-Za-z0-9_]+-[0-9]{10,13}-[0-9]+[.][a-zA-Z0-9_-]+",
	"[a-zA-Z_][a-zA-Z0-9_]*[$][a-zA-Z_][a-zA-Z0-9_]*[$][a-zA-Z_][a-zA-Z0-9_]*:[0-9]+",
	"[a-zA-Z_][a-zA-Z0-9_]*#[a-zA-Z_][a-zA-Z0-9_]*:[a-zA-Z0-9_]+",
	"[0-9]+(?:[.][0-9]+)+[*][0-9]+",
	"(?i:http).*",
))

func LabelShapes() *ragel.TextPlan { return labelShapes }

package vecplan

import "github.com/yaklang/minirehs/ragel"

const (
	ServiceName = 1 << iota
	LocalName
	ServiceAddress
	ServiceShortSuffix
	ServiceLongSuffix
)

const schemes = 1<<conSchemeShort | 1<<conSchemeFour | 1<<conSchemeFive | 1<<conSchemeSix

// The classifier is anchored on a single component, including the
// optional port. A substring elsewhere in the field is not a hostname.
func addressSpan() *ragel.LanguageSpan {
	const port = "(?::[0-9]+)?"
	d, err := ragel.CompileASCIIClassifier([]string{
		"(?i:kubernetes[.]default[.]svc(?:[.][^:]*)?|metadata[.]google[.]internal|instance-data|(?:[^:]*[.])?(?:localtest[.]me|lvh[.]me|vcap[.]me))" + port,
		"(?i:(?:[^:]*[.])?localhost[.]?|localhost[.]localdomain[.]?)" + port,
		"(?i:metadata|\\[?fd00:ec2::254\\]?)" + port,
		"(?i:[^:]+[.](?:nip|xip)[.]io)" + port,
		"(?i:[^:]+[.]sslip[.]io)" + port,
	}, 512)
	if err != nil {
		panic(err)
	}
	q := &ragel.SpanValues{
		PackedAddress: true, PercentLayers: 48, PercentLimit: 96, Padding: ragel.BuildByteSetMask(" \t\r\n"), NumberLabels: ServiceShortSuffix | ServiceLongSuffix,
		LabelBreaks: [4]uint64{1<<'.' | 1<<'-'},
		Views:       1<<spellingSource | 1<<spellingPercent, Classes: d, Max: 5, Prefix: 1024,
		Widths: [64]uint8{conSchemeShort: 6, conSchemeFour: 7, conSchemeFive: 8, conSchemeSix: 9},
		RuneClasses: []ragel.HostRuneRange{
			{Lo: 0xff10, Hi: 0xff19, Bit: 0}, {Lo: 0x3002, Hi: 0x3002, Bit: 1},
			{Lo: 0xff0e, Hi: 0xff0e, Bit: 1}, {Lo: 0xff61, Hi: 0xff61, Bit: 1},
		},
	}
	for _, b := range []byte("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ+\x60") {
		q.Before[b>>6] |= 1 << (b & 63)
	}
	for _, b := range []byte("0123456789abcdefABCDEF.:[]") {
		q.ASCII[b>>6] |= 1 << (b & 63)
	}
	q.SplitOnce['\\'>>6] = 1 << ('\\' & 63)
	q.Split['@'>>6] = 1 << ('@' & 63)
	q.Terminate[0] = 1 << '#'
	p := &ragel.LanguageSpan{After: schemes, Values: q}
	p.Stops[0] = 1<<33 - 1
	for _, b := range []byte("/?\"'>") {
		p.Stops[b>>6] |= 1 << (b & 63)
	}
	return p
}

func (c ContainerFacts) AddressValues(a ragel.FlowActions, tr ragel.TrackKind, decoded bool, index int) (ragel.SpanValue, int, bool) {
	view := spellingSource
	if decoded {
		if !c.has(conPercentScheme) {
			return ragel.SpanValue{}, 0, true
		}
		return a.PrefixSpanValue(tr, spellingPercent, index)
	} else if c.terms&schemes == 0 {
		return ragel.SpanValue{}, 0, true
	}
	return a.SpanValue(tr, view, index)
}

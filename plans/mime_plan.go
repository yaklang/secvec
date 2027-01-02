package plans

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

const (
	MIMEBoundary ragel.Role = iota + 1
	MIMEName
	MIMEFilename
	mimeExtended
	mimeSegment
	mimeCharset
)

func MIMEParameters() *ragel.MIMEPlan { return mimeParamPlan }

var mimeParamPlan = func() *ragel.MIMEPlan {
	s := ragel.MIMESpec{Syntax: MediaSyntax(),
		Essences: []string{"multipart/mixed", "multipart/related", "multipart/alternative"},
		Keys: []ragel.MIMEKey{
			{Name: "boundary", Role: MIMEBoundary, Unique: true, CommaList: true},
			{Name: "name", Role: MIMEName, Unique: true, ValueName: vecplan.JSONNames(), ValueSpelling: vecplan.NameSpelling(), FoldedPrefix: "MP:"},
			{Name: "filename", Role: MIMEFilename, Unique: true},
			{Name: "filename*", Role: mimeExtended, Unique: true},
			{Name: "charset", Role: mimeCharset, Unique: true},
		},
		SingleQuotes: true, DoubledQuotes: true, MaxParams: 1 << 16,
	}
	s.ValueTags['%'] = 1
	for i, key := range [...]string{"filename*0", "filename*1", "filename*2", "filename*3"} {
		for _, spelling := range []string{key, key + "*"} {
			s.Keys = append(s.Keys, ragel.MIMEKey{Name: spelling, Role: mimeSegment, Class: ragel.Class(i)})
		}
	}
	p, err := ragel.CompileMIMEPlan(s)
	if err != nil {
		panic(err)
	}
	return p
}()

// Parameter values borrow the input, including empty assignments. Keep
// duplicate policy separate from the grammar's structural observations.
type MIMEParams struct {
	NameSpelling                                                          ragel.SpellingFacts
	NameFoldedHash                                                        uint64
	Boundary, AltBoundary, Name, Filename, AltFilename, Extended, Charset []byte
	Cont                                                                  [4][]byte
	HasCont, Malformed, UnnamedParts, ProjectName                         bool
}

func (p *MIMEParams) Project(e *ragel.MIMEParameter, value []byte) {
	// The historical API treats an unquoted empty value at field EOF
	// as absent. An empty value before a semicolon is still present.
	if !e.Terminated && e.Quote == 0 && len(value) == 0 {
		value = nil
	}
	// Only duplicate assignments require equality of the two committed spans.
	if e.Duplicate {
		switch e.Role {
		case MIMEBoundary:
			if len(value) != 0 && string(p.Boundary) != string(value) {
				p.AltBoundary = value
			}
		case MIMEFilename:
			if len(value) != 0 && string(p.Filename) != string(value) {
				p.AltFilename = value
			}
		}
		if e.Role != mimeSegment {
			return
		}
	}
	switch e.Role {
	case MIMEBoundary:
		p.Boundary = value
	case MIMEName:
		p.Name = value
		p.NameSpelling, p.NameFoldedHash = e.Spelling, e.FoldedHash
		p.ProjectName = e.Name.Contains || e.Name.Exact || e.ValueTags&1 != 0
	case MIMEFilename:
		p.Filename = value
	case mimeExtended:
		p.Extended = value
	case mimeSegment:
		p.Cont[e.Class] = value
		p.HasCont = true
	case mimeCharset:
		p.Charset = value
	}
}

func ParseMIMEParams(line []byte) (p MIMEParams) {
	var r ragel.MIMEReader
	if err := r.Reset(mimeParamPlan, 0); err != nil {
		p.Malformed = true
		return
	}
	for off := 0; !r.Done(); {
		var e ragel.MIMEParameter
		n, ok, err := r.Next(line[off:], true, &e)
		if err != nil {
			p.Malformed = true
			return
		}
		off += n
		if ok {
			p.Project(&e, line[e.ValueStart:e.ValueEnd])
		}
	}
	f := r.Facts()
	p.Malformed = f.Status != 0
	p.UnnamedParts = f.EssenceID != 0
	return
}

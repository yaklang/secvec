package secvec

import (
	"bytes"
	"strconv"

	"github.com/yaklang/minirehs/ragel"
)

const (
	mimeBoundary ragel.Role = iota + 1
	mimeName
	mimeFilename
	mimeExtended
	mimeSegment
	mimeCharset
)

var mimeParamPlan = func() *ragel.MIMEPlan {
	s := ragel.MIMESpec{
		Essences: []string{"multipart/mixed", "multipart/related", "multipart/alternative"},
		Keys: []ragel.MIMEKey{
			{Name: "boundary", Role: mimeBoundary, Unique: true, CommaList: true},
			{Name: "name", Role: mimeName, Unique: true, ValueName: jsonNames},
			{Name: "filename", Role: mimeFilename, Unique: true},
			{Name: "filename*", Role: mimeExtended, Unique: true},
			{Name: "charset", Role: mimeCharset, Unique: true},
		},
		SingleQuotes: true, DoubledQuotes: true, MaxParams: 1 << 16,
	}
	s.ValueTags['%'] = 1
	for i := 0; i < 4; i++ {
		key := "filename*" + strconv.Itoa(i)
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
type mimeParams struct {
	boundary, altBoundary, name, filename, altFilename, extended, charset []byte
	cont                                                                  [4][]byte
	hasCont, malformed, unnamedParts, projectName                         bool
}

func (p *mimeParams) project(e *ragel.MIMEParameter, value []byte) {
	// The historical API treats an unquoted empty value at field EOF
	// as absent. An empty value before a semicolon is still present.
	if !e.Terminated && e.Quote == 0 && len(value) == 0 {
		value = nil
	}
	if e.Duplicate {
		switch e.Role {
		case mimeBoundary:
			if len(value) != 0 && !bytes.Equal(p.boundary, value) {
				p.altBoundary = value
			}
		case mimeFilename:
			if len(value) != 0 && !bytes.Equal(p.filename, value) {
				p.altFilename = value
			}
		}
		if e.Role != mimeSegment {
			return
		}
	}
	switch e.Role {
	case mimeBoundary:
		p.boundary = value
	case mimeName:
		p.name = value
		p.projectName = e.Name.Contains || e.Name.Exact || e.ValueTags&1 != 0
	case mimeFilename:
		p.filename = value
	case mimeExtended:
		p.extended = value
	case mimeSegment:
		p.cont[e.Class] = value
		p.hasCont = true
	case mimeCharset:
		p.charset = value
	}
}

func parseMIMEParams(line []byte) (p mimeParams) {
	var r ragel.MIMEReader
	if err := r.Reset(mimeParamPlan, 0); err != nil {
		p.malformed = true
		return
	}
	for off := 0; !r.Done(); {
		var e ragel.MIMEParameter
		n, ok, err := r.Next(line[off:], true, &e)
		if err != nil {
			p.malformed = true
			return
		}
		off += n
		if ok {
			p.project(&e, line[e.ValueStart:e.ValueEnd])
		}
	}
	f := r.Facts()
	p.malformed = f.Status != 0
	p.unnamedParts = f.EssenceID != 0
	return
}

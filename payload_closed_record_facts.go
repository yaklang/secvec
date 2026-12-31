package secvec

import (
	"sync"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// DocumentRoleColumns supplies an optional reducer to the existing
// layout cursor. It never owns the source or opens a second input.
func DocumentRoleColumns() (*ragel.ColumnForms, error) { return documentRoleColumns() }

var documentRoleColumns = sync.OnceValues(func() (*ragel.ColumnForms, error) {
	return vecplan.ClosedRecordColumns(vecplan.MarkupAtoms{
		Start: pageStart, Heading: plainHeading, Text: plainText, Space: htmlGap, Path: localAnchorPath, Attr: plainAttr,
	})
})

// DocumentRoles distinguishes bounded syntactic evidence from a decision
// about a particular family. An incomplete record cannot justify any role.
type DocumentRoles struct {
	HTMLKind                   string
	Page, FileRecord, Manifest bool
	NumericRows                bool
	Table                      ragel.TableSummary
	Status                     ragel.GrammarStatus
}

func ProjectDocumentRoles(s *ragel.ColumnFormsResult) DocumentRoles {
	if s == nil {
		return DocumentRoles{Status: ragel.Invalid}
	}
	d := DocumentRoles{Status: s.Status}
	if d.Status != 0 {
		return d
	}
	modes := s.Forms
	object := modes&vecplan.FileObject != 0 && s.RecordStart > 0 && s.RecordStart < s.Width && s.Record.Checked && s.Record.AcceptedProfiles&1 != 0
	archive := modes&vecplan.FileDirectory != 0 && s.Count < vecplan.ManifestEntryLimit
	d.Manifest = archive || object && modes&vecplan.FileMemberList != 0
	d.FileRecord = object || archive || modes&(vecplan.FileText|vecplan.FileTable|vecplan.FilePDF) != 0
	d.Table = s.Table
	d.NumericRows = modes&vecplan.FileNumberRows != 0
	d.Page = modes&(vecplan.MarkupPage|vecplan.MarkupLandmarks|vecplan.MarkupHeading) != 0
	switch {
	case modes&(vecplan.MarkupLogin|vecplan.MarkupLoginPage|vecplan.MarkupPhoto|vecplan.MarkupProfile|vecplan.MarkupSearchPage|vecplan.MarkupLabeledLogin|vecplan.MarkupSearch) != 0:
		d.HTMLKind = "form"
	case modes&vecplan.MarkupComponentButton != 0 || modes&vecplan.MarkupBoundInput != 0 && s.Equal&1 != 0 || modes&vecplan.MarkupBoundInputReversed != 0 && s.Equal&2 != 0:
		d.HTMLKind = "component"
	case d.Page:
		d.HTMLKind = "page"
	case modes&vecplan.MarkupData != 0:
		d.HTMLKind = "data"
	}
	return d
}

// Explains reports only the compatible family of this closed record.
// It is a context predicate, not a decision about independent evidence.
func (d DocumentRoles) Explains(family string) bool {
	if d.Status != 0 {
		return false
	}
	switch family {
	case ClassXSS:
		return d.HTMLKind != ""
	case ClassXXE:
		return d.Page
	case ClassCRLF:
		return d.FileRecord || d.NumericRows
	}
	return false
}

// Tabular reports a complete rectangular record with at least one
// data row. A partial or unrequested table carries no such evidence.
func (d DocumentRoles) Tabular() bool {
	return d.Status == 0 && d.Table.Status == 0 && d.Table.Rows >= 2 && d.Table.Columns >= 2
}

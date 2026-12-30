//go:build minirehs_regions && secvec_training

package secvec

// AuditPositionDim is the width of the position stage, version 1. It has
// no effect on any model layout. The stage is sparse. A missing row
// must not be interpreted as a scan with no hits.
const AuditPositionDim = 24

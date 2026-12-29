//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

var httpReqRecordEvalSpec = func() ragel.RequestRecordEvalSpec {
	methods, err := ragel.CompileASCIIClassifier([]string{
		`GET|HEAD|POST|PUT|DELETE|PATCH|OPTIONS|MOVE|COPY|PROPFIND|MKCOL|TRACE|CONNECT`,
	}, 256)
	if err != nil {
		panic(err)
	}
	destMask, err := ragel.CompileLiteralMask([]ragel.LiteralBit{
		{Bit: 0, Text: "/etc/"}, {Bit: 0, Text: "/proc/"}, {Bit: 0, Text: "/var/run/"},
	})
	if err != nil {
		panic(err)
	}
	forbidH2, err := ragel.CompileASCIIClassifier([]string{
		`(?i:connection|keep-alive|proxy-connection|transfer-encoding|upgrade)`,
	}, 256)
	if err != nil {
		panic(err)
	}
	clsHdrs, err := ragel.CompileASCIIClassifier([]string{
		`(?i:x-original-url|x-rewrite-url|x-forwarded-user|x-custom-ip-authorization|x-remote-user|x-authenticated-user)`,
		`(?i:authorization)`,
		`(?i:x-http-method-override|x-method-override|x-original-method)`,
		`(?i:x-forwarded-host)`,
	}, 512)
	if err != nil {
		panic(err)
	}
	return ragel.RequestRecordEvalSpec{
		Plan:              requestExcerptPlan,
		HostRole:          recordHost,
		ContentTypeRole:   recordCT,
		ContentLengthRole: recordCL,
		TransferEncRole:   recordTE,
		DepthRole:         requestDepth,
		DestinationRole:   requestDestination,
		ChunkedClass:      recordHasChunked,
		MediaClassMask:    recordJSONEssence | recordFormEssence | recordMultipartEssence,
		MethodWords:       methods,
		SensitiveDestMask: destMask,
		DestExtMask:       primaryScriptExtMask,
		ForbiddenH2Roles:  forbidH2,
		ClassifiedHdrs:    clsHdrs,
		BodyJSONSpec:      httpJSONStructureSpec,
		QueryKVSpec:       httpKVListSpec,
	}
}()

// A request message encoded into a parameter must recover one complete
// record on the active view. Only incomplete traffic accepts deferred protocol cues.
func (w *HTTPRegionWorkspace) captureRequestRecord(index int, f httpParamRef, m *httpFieldMeta, out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts) {
	if m.literal || m.markdown || eqFoldASCII(unsafeStrBytes(f.name), "markdown") || st.BytesTotal < 14 || st.BytesTotal > 3*maxProofBytes || st.RawByteMask[0]&1 != 0 {
		return
	}
	width := out.Width()
	plainBody := f.loc == LocBody && m.container == httpOpaque && m.plainText && m.invalidEscapes == 0 && isFullFieldScanMeta(width, f, m, st)
	jsonRecord := f.loc == LocBody && m.container == httpJSON && wholeScalarFieldMeta(width, f, m, st)
	if !plainBody && !jsonRecord && !wholeHTTPArgumentMeta(width, f, m, st) {
		return
	}
	vs := ragel.ViewSpec{Kind: ragel.ViewRaw, MaxBytes: 3 * maxProofBytes}
	tr := ragel.TrackRaw
	switch {
	case (f.loc == LocQuery || m.container == httpForm) && (st.URLEncBytes != 0 || st.QueryPlusDecoded):
		if st.HasDecoded && st.NestedLayers <= 1 && !maskHas(&st.NormByteMask, '%') &&
			!(st.NormIndentedLines > 0 && maskHas(&st.NormByteMask, '/')) {
			cgRaw, okR := outColdGateBits(out, ragel.TrackRaw)
			cgDec, okD := outColdGateBits(out, ragel.TrackDecoded)
			if okR && okD && (cgRaw|cgDec)&(1<<cgBitReqRecord|1<<cgBitUploadExcerpt) == 0 {
				return
			}
		}
		vs = ragel.ViewSpec{Kind: ragel.ViewPercent, Percent: viewPctFormUTF8, MaxBytes: 3 * maxProofBytes}
		tr = ragel.TrackDecoded
	case m.container == httpJSON && (st.Backslashes > 0 || maskHas(&st.RawByteMask, '\\')) && !w.legacyJSONStrings:
		if !maskHas(&st.RawByteMask, '\n') && !maskHas(&st.RawByteMask, '\r') &&
			!maskHas(&st.NormByteMask, '\n') && !maskHas(&st.NormByteMask, '\r') &&
			!maskHas(&st.RawByteMask, ':') && outLexBits(out, ragel.TrackRaw)&(1<<lexEscLF) == 0 {
			return
		}
		vs = ragel.ViewSpec{Kind: ragel.ViewJSON, MaxBytes: 3 * maxProofBytes}
		tr = ragel.TrackDecoded
	default:
		if !(st.RawIndentedLines > 0 && maskHas(&st.RawByteMask, '/')) {
			if cgRaw, okR := outColdGateBits(out, ragel.TrackRaw); okR && cgRaw&(1<<cgBitReqRecord|1<<cgBitUploadExcerpt) == 0 {
				return
			}
		}
	}
	rf, ok := out.EvalRequestRecordView(vs, ragel.RequestLine, httpReqRecordEvalSpec)
	if !ok && vs.Kind == ragel.ViewPercent {
		vs = ragel.ViewSpec{Kind: ragel.ViewPercent, Percent: viewPctFormKeepNul, MaxBytes: 3 * maxProofBytes}
		rf, ok = out.EvalRequestRecordView(vs, ragel.RequestLine, httpReqRecordEvalSpec)
	}
	if !ok {
		return
	}
	var beh HTTPBehavior
	if rf.Facts.First.Terminated && rf.TargetStartsRoot && !rf.Facts.InteriorCR {
		switch {
		case rf.IsHTTP09 && rf.HasValidHost:
			beh = HTTPBehaviorJSONParser
		case rf.ValidVersion && rf.HeaderCount > 0 && ((rf.HasChunkedTE && rf.HasContentLength) || (rf.HasDupCLConflict && w.frame.batch.stats.Incomplete) || rf.HasNegativeCL || (rf.HasChunkedTE && rf.Facts.Separated) || rf.HasSecondReqLine):
			beh = HTTPBehaviorEmbeddedSmuggling
		case rf.ValidVersion && rf.HasObsFold:
			beh = HTTPBehaviorJSONParser
		case rf.ValidVersion && (rf.HasDestScriptExt || rf.HasMultipartUpload):
			beh = HTTPBehaviorFileUpload
		case rf.ValidVersion && (rf.HasDepthInfinity || rf.HasSensitiveDest):
			beh = HTTPBehaviorSystemPath
		case rf.ValidVersion && (rf.Facts.Path.Seen&(1<<requestPathParent) != 0 || rf.Facts.Path.Last&(1<<requestPathParentEnd|1<<requestPathLeaf) != 0):
			beh = HTTPBehaviorSystemPath
		case rf.ValidVersion && (rf.ClassifiedHdrBits&(1<<0) != 0 || rf.DupClassifiedHdrBits&(1<<1) != 0):
			beh = HTTPBehaviorAuthTamper
		case rf.ValidVersion && rf.ClassifiedHdrBits&(1<<2|1<<3) != 0:
			beh = HTTPBehaviorEmbeddedSmuggling
		case rf.ValidVersion && (rf.BodyJSONRuleHits&(1<<0) != 0 || rf.QueryKVRuleHits&(1<<0) != 0):
			beh = HTTPBehaviorEmbeddedSmuggling
		case rf.ValidVersion && ((rf.BodyJSONRuleHits&(1<<1) != 0 && rf.BodyJSONRuleHits&(1<<2) != 0) || rf.BodyJSONRuleHits&(1<<3|1<<4) != 0 || rf.BodyJSONDupDiff&(svKeyRole|svKeyAdmin|svKeyAction|svKeyScope) != 0):
			beh = HTTPBehaviorAuthTamper
		case rf.ValidVersion && rf.BodyJSONRuleHits&(1<<5|1<<6|1<<16) != 0:
			beh = HTTPBehaviorQueryOperator
		case rf.ValidVersion && rf.BodyJSONRuleHits&(1<<8|1<<15) != 0:
			beh = HTTPBehaviorCommand
		case rf.ValidVersion && (rf.QueryKVRuleHits&(1<<1|1<<2|1<<3) != 0 || rf.QueryKVAnomaly):
			beh = HTTPBehaviorHPP
		case rf.ValidVersion && rf.HeaderCount > 0:
			if sf, sOK := out.EvalScalarView(vs, ragel.ScalarViewSpec{
				MaxBytes:         3 * maxProofBytes,
				AllowPercentPeel: 1,
				Percent:          viewPctFormKeepNul,
				Literals:         httpScalarProofMask,
			}); sOK {
				beh = scalarMaskToBehavior(sf.LiteralHitsLo)
			}
			if beh == 0 {
				if nf, nOK := out.EvalNumericRelation(vs, httpSQLBoolWords, scalarFoldPlan); nOK && nf.Matched && (nf.WasFolded || nf.HadInlineComment || (nf.HadQuote && nf.HadTrailComment)) {
					beh = HTTPBehaviorSQL
				}
			}
		}
	}
	if beh == 0 && maskHas(&st.RawByteMask, ':') {
		if rfH2, okH2 := out.EvalRequestRecordView(vs, ragel.RequestPseudo, httpReqRecordEvalSpec); okH2 &&
			rfH2.PseudoMethodOK && (rfH2.PseudoForbiddenHdr || rfH2.HasDupCLConflict || rfH2.HasNegativeCL || (rfH2.HasChunkedTE && rfH2.HasContentLength)) {
			beh = HTTPBehaviorEmbeddedSmuggling
		}
	}
	if beh == 0 && rf.HasLF && (!rf.Facts.First.Terminated || !rf.ValidVersion) {
		if rfF, okF := out.EvalRequestRecordView(vs, ragel.RequestFields, httpReqRecordEvalSpec); okF && rfF.HeaderCount > 0 {
			switch {
			case (rfF.HasChunkedTE && rfF.HasContentLength) || rfF.HasDupCLConflict || rfF.HasNegativeCL || rfF.HasSecondReqLine || rfF.ClassifiedHdrBits&(1<<2|1<<3) != 0:
				beh = HTTPBehaviorEmbeddedSmuggling
			case rfF.ClassifiedHdrBits&(1<<0) != 0 || rfF.DupClassifiedHdrBits&(1<<1) != 0:
				beh = HTTPBehaviorAuthTamper
			case rfF.HasDestScriptExt || rfF.HasMultipartUpload:
				beh = HTTPBehaviorFileUpload
			}
		}
	}
	if beh != 0 {
		w.recordFieldProof(index, f.loc, beh, tr)
	}
}

func (p recordMatch) withDeferredProtocol(deferred scalarProof, incomplete bool, size int, tr ragel.TrackKind) recordMatch {
	if p.family == "" && incomplete && deferred.family != "" {
		return recordMatch{deferred, 0, size, tr == ragel.TrackDecoded}
	}
	return p
}

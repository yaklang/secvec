//go:build minirehs_regions

package secvec_tests

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The immutable ledger contains only file paths and Go Test function names
// at main ad30494. A path alone denotes a helper, fuzz target or benchmark
// file without a Test function. There are no fixture values in the ledger.
// Tests remain runnable without Git, a second checkout or any corpus.
//
// An anchor identifies a behavior to compare, not a claim of case-by-case
// equivalence. The original function can contain other checks, a larger
// table or a policy decision still pending migration. The new functions
// are run by the TestFeature selector, never invoked recursively here.
var migrations = []struct{ area, historical, current string }{
	{"dictionaries",
		"IdentifierFoldIsExplicit TokenSearchBoundaryParity LiteralSetStreamingParity LiteralSetTerminalParity",
		"LexicalSubscriptions BoundedCallSubscriptions"},
	{"expressions",
		"DecimalIdentityBySplit DecimalIdentityCanonical DecimalArithmeticAgainstRationals ExactDecimalRelations LexicalAtomsNumericAndOverflowComparison ArgumentAssignment",
		"DecimalIdentityBySplit HistoricalDecimalRelations WideDecimalProvenance ExactArithmetic BoundedEvidence"},
	{"local heads",
		"InvocationOwnership InvocationIsolation CallPredicateBindings LocalBindingFollowsExpressionNotDocument PartialParentKeepsCompleteChildExplanation",
		"LocalCallWitness PartialParentKeepsChild BoundedCallSubscriptions"},
	{"stream lifecycle",
		"TransportFlushesEveryKindOfCarry DeclaredTransportIsLexicalUntilDecoded ResourceBudgetOverflowNeverSilent DeclaredFieldOverflowParity",
		"FieldCarry PendingAndEOF ResourceRecovery BoundedWorkAndAllocation"},
	{"field boundaries",
		"ScreenLiteralPlusByLocation EncodedScalarFieldBoundary ScalarDecodeMaskFollowsEmittedBytes HTTPSourceFormEdges EscapedFormValueIsolation",
		"FramedPayloadParity ParameterOwnership RoleSpecificPlus FlowViewAccounting"},
	{"framing and directions",
		"WireMessageFraming ChunkExtensionSyntax HTTPSourceCoordinates HTTPSourceChunkBounds HTTPPositionRoles RequestResponseClosedLoopExchangeAnalysis",
		"ChunkedCoordinates SourceAcrossChunks HeaderBodyReferences RoleDependencies TruncationKeepsPrefix ResponseReadout"},
	{"cookie ownership",
		"CookieLaneIdentity CookieLaneDetectionParity HTTPRegionsCookieValueAndSaturation CookieArgumentViews",
		"CookieSlotOwnership CookieNameBudget CookieLineRecovery CookieFramingCost"},
	{"structured bodies",
		"JSONContainerFraming JSONContainerFramingOffsets JSONLiteralOffsets HTTPParamJSONScopesAndArrays MorphemeHTTPPrivateViewsInLiteralJSON MultipartDispositionDependsOnContainer MultipartFieldBoundaries HTTPMultipartFieldOwnership",
		"JSONChildProjection JSONReferenceScopes JSONRecovery MultipartOwnership StructuredBodyChildCommit"},
	{"projection handoff",
		"HTTPParamEmbedding HTTPParamIntegrityAndReuse HTTPExplanationOnlyUsesSelectedParameter MorphemeProjectionFieldParity MorphemeHTTPFieldOffsets",
		"HTTPFieldReadout FactToCoordinate FullFieldParity StructureReadout"},
	{"selection and reuse",
		"SharedLaneRetainsEveryOccurrence HTTPInterleavedEqualValues HTTPFieldGrammarWithRepeatedValues HTTPRegionsSelectionPreservesContext HTTPWorkspaceReuse HTTPRegionsWorkerReuse HTTPRegionsCoverageAndErrors HTTPRegionsReuseAllocs HTTPRegionsWideAndBudgeted VerifiedReadRequiresSelectionCoverage SentinelDoesNotCertifyFullInspection HTTPSourceChunkBounds",
		"RetainedFieldIdentity DetectorBudgetAndReuse SelectionCoverage BoundedSourceMapping"},
	{"numeric layout",
		"ExplainableDimensions MatryoshkaPrefixIdentityAndSQ8 EmbedRagelBatchBitExactParityAndHTTPParams ScalarAndStreamingSketchBits ScalarProjectionBits RawHistogramEntropyUsesCompleteSpan FastHTTPASCIIZeroULPParity DelayedHTTPScalarProjectionParity HTTPScalarCandidateBitExact",
		"CoordinateInventory AllTierQuantization BatchCoordinates ScalarBitsByRole"},
	{"production ownership",
		"ZeroImperativeStringRescans MorphemeHTTPDeclaredSingleView MemberCallGateUsesSingleView",
		"NoRegionReplayAfterFraming ProductionBoundary BoundaryRejectsReentry DetachedProjectionBoundary"},
	{"business controls",
		"OrdinaryWireFramingAndPaths EncodingEvidencePriority PassiveLinksKeepTheirFieldRole HTTPUploadHandlerPathIsNotAnUploadedFilename EmbeddedSerializationTextBoundaries FastHTTPASCIIZeroULPParity DelayedHTTPScalarProjectionParity MorphemeEquivalentJSONControl MorphemeHTTPDeclaredSingleView HTTPShadowResultInto HTTPResultScoreAndTraceReuse",
		"BusinessPatchControls"},
}

func TestFeatureMigrationInventory(t *testing.T) {
	data, err := os.ReadFile("testdata/main_ad30494.tsv")
	if err != nil {
		t.Fatal(err)
	}
	sources := map[string][]string{}
	files := map[string]bool{}
	count := 0
	for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		cols := strings.Split(line, "\t")
		p := cols[0]
		if !strings.HasSuffix(p, "_test.go") || !filepath.IsLocal(p) || files[p] {
			t.Fatalf("invalid or duplicated source file %q", p)
		}
		files[p] = true
		for _, name := range cols[1:] {
			if !token.IsIdentifier(name) || !strings.HasPrefix(name, "Test") {
				t.Fatalf("invalid test identifier in %s", p)
			}
			for _, old := range sources[name] {
				if p == old {
					t.Fatalf("duplicate %s/%s", p, name)
				}
			}
			sources[name] = append(sources[name], p)
			count++
		}
	}
	if len(files) != 393 || count != 1351 {
		t.Fatalf("unexpected ledger extent %d files %d tests", len(files), count)
	}
	// Inspect local contracts (including field ownership) plus the hook requiring
	// access to the detector's non-exported session and delivery boundary.
	local, err := filepath.Glob("*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	local = append(local, "../feature_fact_projection_test.go")
	// Keep exercising the ownership contract throughout the move from
	// the white-box package to the public API tests. Never skip it.
	if _, err := os.Stat("compat_feature_field_ownership_test.go"); os.IsNotExist(err) {
		local = append(local, "../feature_field_ownership_test.go")
	} else if err != nil {
		t.Fatal(err)
	}
	implemented := map[string]bool{}
	for _, filename := range local {
		f, err := parser.ParseFile(token.NewFileSet(), filename, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || fn.Body == nil || !strings.HasPrefix(fn.Name.Name, "TestFeature") {
				continue
			}
			name := strings.TrimPrefix(fn.Name.Name, "TestFeature")
			if name == "MigrationInventory" {
				continue
			}
			if implemented[name] {
				t.Errorf("ambiguous feature test %s", name)
			}
			implemented[name] = true
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if sel, ok := n.(*ast.SelectorExpr); ok {
					switch sel.Sel.Name {
					case "Skip", "SkipNow", "Skipf":
						t.Errorf("%s contains an unconditional or conditional skip", fn.Name.Name)
					}
				}
				return true
			})
		}
	}
	linked, anchors, paths := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, group := range migrations {
		if group.area == "" || group.historical == "" || group.current == "" {
			t.Fatal("empty migration group")
		}
		for _, old := range strings.Fields(group.historical) {
			name := "Test" + old
			pathsForName := sources[name]
			if len(pathsForName) != 1 {
				t.Errorf("%s has an absent or ambiguous anchor %s", group.area, name)
				continue
			}
			anchors[name] = true
			paths[pathsForName[0]] = true
		}
		for _, target := range strings.Fields(group.current) {
			if !implemented[target] {
				t.Errorf("%s lost TestFeature%s", group.area, target)
			}
			linked[target] = true
		}
	}
	for name := range implemented {
		if !linked[name] {
			t.Errorf("missing migration entry for TestFeature%s", name)
		}
	}
	t.Logf("ad30494: %d files, %d named tests; %d behavior anchors in %d files, %d without an anchor; %d new checks. Results are reported by the individual tests.", len(files), count, len(anchors), len(paths), count-len(anchors), len(implemented))
}

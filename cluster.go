package secvec

import (
	"math"
	"sort"
)

// ClusterConfig configures two-stage unsupervised clustering & auto-tagging across 64/128/256d spaces.
type ClusterConfig struct {
	Space               SpaceKind
	InputDim            int     // 64, 128, or 256 (0 = auto-infer from input)
	SimilarityThreshold float32 // Canopy cosine threshold to form a new cluster (default 0.78)
	MaxClusters         int     // Upper bound on cluster count (default 64)
	MinClusterSize      int     // Clusters smaller than this are marked noise/singleton (default 2)
	AutoTagMinConf      float32 // Minimum confidence to inherit label from reference Model (default 0.65)
}

// DefaultClusterConfig returns sensible defaults for payload, HTTP flow, or wire clustering.
func DefaultClusterConfig(space SpaceKind) ClusterConfig {
	dim := DimPVec
	switch space {
	case SpaceFlow:
		dim = DimPVec2x
	case SpaceWire:
		dim = DimPVec4x
	}
	return ClusterConfig{
		Space:               space,
		InputDim:            dim,
		SimilarityThreshold: 0.78,
		MaxClusters:         64,
		MinClusterSize:      2,
		AutoTagMinConf:      0.65,
	}
}

// Cluster represents a discovered homogeneous group of vectors with medoid samples
// and optional auto-suggested taxonomy labels.
type Cluster struct {
	ID              int              `json:"id"`
	Dim             int              `json:"dim"`
	Size            int              `json:"size"`
	Cohesion        float32          `json:"cohesion"`
	CentroidUnit    []float32        `json:"centroid_unit"`
	CentroidRaw     []float32        `json:"centroid_raw"`
	MemberIndices   []int            `json:"member_indices"`
	MedoidIndices   []int            `json:"medoid_indices"`
	TopFeatures     []DimExplanation `json:"top_features"`
	SuggestedLabel  string           `json:"suggested_label"`
	SuggestedMeta   ClassMeta        `json:"suggested_meta"`
	MatchConfidence float32          `json:"match_confidence"`
	IsNovel         bool             `json:"is_novel"`
}

// ClusterReport summarizes unsupervised clustering results.
type ClusterReport struct {
	Clusters       []Cluster `json:"clusters"`
	NoiseIndices   []int     `json:"noise_indices"`
	NovelClusters  int       `json:"novel_clusters"`
	TaggedClusters int       `json:"tagged_clusters"`
}

// ClusterAndTag clusters 64d PVec vectors (v1 compatible).
func ClusterAndTag(rawVecs []PVec, refModel *Model, cfg ClusterConfig) ClusterReport {
	slices := make([][]float32, len(rawVecs))
	for i := range rawVecs {
		v := rawVecs[i]
		slices[i] = v[:]
	}
	cfg.InputDim = DimPVec
	return ClusterAndTagSlices(slices, refModel, cfg)
}

// ClusterAndTag2x clusters 128d PVec2x vectors.
func ClusterAndTag2x(rawVecs []PVec2x, refModel *Model, cfg ClusterConfig) ClusterReport {
	slices := make([][]float32, len(rawVecs))
	for i := range rawVecs {
		v := rawVecs[i]
		slices[i] = v[:]
	}
	cfg.InputDim = DimPVec2x
	return ClusterAndTagSlices(slices, refModel, cfg)
}

// ClusterAndTag4x clusters 256d PVec4x vectors.
func ClusterAndTag4x(rawVecs []PVec4x, refModel *Model, cfg ClusterConfig) ClusterReport {
	slices := make([][]float32, len(rawVecs))
	for i := range rawVecs {
		v := rawVecs[i]
		slices[i] = v[:]
	}
	cfg.InputDim = DimPVec4x
	return ClusterAndTagSlices(slices, refModel, cfg)
}

// ClusterAndTagSlices groups unlabeled vectors of dimension 64, 128, or 256 via Canopy +
// Spherical K-Means refinement, extracts medoid indices and white-box explanations, and
// auto-tags known CWE/ATT&CK clusters while highlighting novel clusters.
func ClusterAndTagSlices(rawVecs [][]float32, refModel *Model, cfg ClusterConfig) ClusterReport {
	n := len(rawVecs)
	if n == 0 {
		return ClusterReport{}
	}
	D := cfg.InputDim
	if !ValidInputDim(D) {
		if ValidInputDim(len(rawVecs[0])) {
			D = len(rawVecs[0])
		} else {
			D = DimPVec
		}
	}
	if cfg.SimilarityThreshold <= 0 {
		cfg.SimilarityThreshold = 0.78
	}
	if cfg.MaxClusters <= 0 {
		cfg.MaxClusters = 64
	}
	if cfg.MinClusterSize <= 0 {
		cfg.MinClusterSize = 2
	}
	if cfg.AutoTagMinConf <= 0 {
		cfg.AutoTagMinConf = 0.65
	}

	ones := make([]float32, D)
	for i := range ones {
		ones[i] = 1.0
	}
	adapted := make([][]float32, n)
	units := make([][]float32, n)
	for i, rv := range rawVecs {
		buf := make([]float32, D)
		copy(buf, rv[:minInt(len(rv), D)])
		adapted[i] = buf
		u := make([]float32, D)
		TierUnitInto(u, buf)
		units[i] = u
	}

	// Stage 1: Online Canopy leader pass using active-subspace cosine
	var centers [][]float32
	assign := make([]int, n)
	for i := 0; i < n; i++ {
		bestC := -1
		bestSim := float32(-2.0)
		for c := range centers {
			sim := WeightedActiveCosine(units[i], centers[c], ones)
			if sim > bestSim {
				bestSim = sim
				bestC = c
			}
		}
		if bestC >= 0 && (bestSim >= cfg.SimilarityThreshold || len(centers) >= cfg.MaxClusters) {
			assign[i] = bestC
		} else {
			centers = append(centers, append([]float32(nil), units[i]...))
			assign[i] = len(centers) - 1
		}
	}

	// Stage 2: Block-normalized Spherical K-Means refinement
	k := len(centers)
	for iter := 0; iter < 8; iter++ {
		for c := 0; c < k; c++ {
			sum := make([]float32, D)
			cnt := 0
			for i := 0; i < n; i++ {
				if assign[i] == c {
					for d := 0; d < D; d++ {
						sum[d] += units[i][d]
					}
					cnt++
				}
			}
			if cnt > 0 {
				normalizeByBlock64InPlace(sum)
				centers[c] = sum
			}
		}
		changed := false
		for i := 0; i < n; i++ {
			bestC := 0
			bestSim := float32(-2.0)
			for c := 0; c < k; c++ {
				sim := WeightedActiveCosine(units[i], centers[c], ones)
				if sim > bestSim {
					bestSim = sim
					bestC = c
				}
			}
			if assign[i] != bestC {
				assign[i] = bestC
				changed = true
			}
		}
		if !changed {
			break
		}
	}

	var report ClusterReport
	for c := 0; c < k; c++ {
		var members []int
		sumRaw := make([]float32, D)
		var sumSim float64
		for i := 0; i < n; i++ {
			if assign[i] == c {
				members = append(members, i)
				for d := 0; d < D; d++ {
					sumRaw[d] += adapted[i][d]
				}
				sumSim += float64(WeightedActiveCosine(units[i], centers[c], ones))
			}
		}
		if len(members) < cfg.MinClusterSize {
			report.NoiseIndices = append(report.NoiseIndices, members...)
			continue
		}
		invM := float32(1.0 / float64(len(members)))
		for d := 0; d < D; d++ {
			sumRaw[d] *= invM
		}

		ranked := make([]int, len(members))
		copy(ranked, members)
		sort.Slice(ranked, func(i, j int) bool {
			return WeightedActiveCosine(units[ranked[i]], centers[c], ones) > WeightedActiveCosine(units[ranked[j]], centers[c], ones)
		})
		medN := minInt(3, len(ranked))

		cl := Cluster{
			Dim:           D,
			Size:          len(members),
			Cohesion:      float32(sumSim / float64(len(members))),
			CentroidUnit:  centers[c],
			CentroidRaw:   sumRaw,
			MemberIndices: members,
			MedoidIndices: ranked[:medN],
			TopFeatures:   ExplainSlice(sumRaw, 5),
			IsNovel:       true,
		}
		if refModel != nil {
			pred := refModel.PredictSlice(sumRaw)
			cl.MatchConfidence = pred.Confidence
			if !pred.IsOOD && pred.Confidence >= cfg.AutoTagMinConf && pred.ProtoSimilarity >= 0.64 {
				cl.SuggestedLabel = pred.Label
				cl.SuggestedMeta = pred.Meta
				cl.IsNovel = false
			}
		}
		report.Clusters = append(report.Clusters, cl)
	}

	sort.Slice(report.Clusters, func(i, j int) bool {
		return report.Clusters[i].Size > report.Clusters[j].Size
	})
	for i := range report.Clusters {
		report.Clusters[i].ID = i
		if report.Clusters[i].IsNovel {
			report.Clusters[i].SuggestedLabel = "NovelCluster#" + itoaSmall(i)
			report.NovelClusters++
		} else {
			report.TaggedClusters++
		}
	}
	return report
}

// PromoteCluster teaches dstModel to recognize a discovered 64d Cluster (v1 compatible).
func PromoteCluster(dstModel *Model, cl Cluster, allVecs []PVec, meta ClassMeta) error {
	slices := make([][]float32, 0, len(cl.MemberIndices))
	for _, idx := range cl.MemberIndices {
		if idx >= 0 && idx < len(allVecs) {
			v := allVecs[idx]
			slices = append(slices, append([]float32(nil), v[:]...))
		}
	}
	return dstModel.LearnIncrementalSlice(meta, slices, 2)
}

// PromoteClusterSlices teaches dstModel to recognize a discovered 64/128/256d Cluster.
func PromoteClusterSlices(dstModel *Model, cl Cluster, allVecs [][]float32, meta ClassMeta) error {
	slices := make([][]float32, 0, len(cl.MemberIndices))
	for _, idx := range cl.MemberIndices {
		if idx >= 0 && idx < len(allVecs) {
			slices = append(slices, allVecs[idx])
		}
	}
	return dstModel.LearnIncrementalSlice(meta, slices, 2)
}

func itoaSmall(x int) string {
	if x == 0 {
		return "0"
	}
	var buf [12]byte
	pos := len(buf)
	for x > 0 {
		pos--
		buf[pos] = byte('0' + x%10)
		x /= 10
	}
	return string(buf[pos:])
}

// ==================== Unsupervised Quality-Center Neighborhood & Contrastive Feature Audit ====================

// ClusterAuditConfig configures quality-center neighborhood auditing (impostor detection,
// boundary/rim sub-clustering, and contrastive feature discovery).
type ClusterAuditConfig struct {
	TopFeatureCount  int     // Top white-box drivers reported per center (default 5)
	RimQuantile      float64 // Farthest tail quantile treated as boundary/rim samples (default 0.90 -> farthest 10%)
	MaxImpostors     int     // Max cross-class impostor alerts retained (default 32)
	MaxContrastDims  int     // Max contrastive feature deltas returned (default 12)
	MaxNovelClusters int     // Max unsupervised clusters formed on boundary/rim samples (default 16)
	RimClusterThresh float32 // Canopy cosine threshold for rim sub-clustering (default 0.78)
}

// DefaultClusterAuditConfig returns sensible defaults for auditing prototype neighborhoods.
func DefaultClusterAuditConfig() ClusterAuditConfig {
	return ClusterAuditConfig{
		TopFeatureCount:  5,
		RimQuantile:      0.90,
		MaxImpostors:     32,
		MaxContrastDims:  12,
		MaxNovelClusters: 16,
		RimClusterThresh: 0.78,
	}
}

// AuditClusterSummary summarizes the empirical sample neighborhood around one learned quality center.
type AuditClusterSummary struct {
	Class         string           `json:"class"`
	ProtoIdx      int              `json:"proto_idx"`
	Count         int              `json:"count"`
	MeanSim       float32          `json:"mean_sim"`
	MinSim        float32          `json:"min_sim"`
	RimCount      int              `json:"rim_count"`
	ImpostorCount int              `json:"impostor_count"`
	TopWhiteBox   []DimExplanation `json:"top_white_box,omitempty"`
}

// ImpostorAlert records a sample whose nearest learned quality center belongs to a different class.
type ImpostorAlert struct {
	SampleIdx    int     `json:"sample_idx"`
	TrueLabel    string  `json:"true_label"`
	NearestClass string  `json:"nearest_class"`
	NearestProto int     `json:"nearest_proto"`
	NearestSim   float32 `json:"nearest_sim"`
	OwnSim       float32 `json:"own_sim"`
	Margin       float32 `json:"margin"` // NearestSim - OwnSim (> 0 means intruded into wrong center)
}

// FeatureContrast highlights a feature dimension with high mean separation between cross-class
// impostors (or rim samples) and well-centered clean samples.
type FeatureContrast struct {
	DimIdx       int              `json:"dim_idx"`
	Name         string           `json:"name"`
	CNName       string           `json:"cn_name"`
	Kind         Interpretability `json:"kind"`
	ImpostorMean float32          `json:"impostor_mean"`
	CleanMean    float32          `json:"clean_mean"`
	Delta        float32          `json:"delta"` // ImpostorMean - CleanMean
}

// ClusterAuditReport captures full quality-center neighborhood health, cross-class impostors,
// contrastive feature drift, and unsupervised rim sub-clusters.
type ClusterAuditReport struct {
	TotalSamples        int                   `json:"total_samples"`
	TotalImpostors      int                   `json:"total_impostors"`
	TotalRimSamples     int                   `json:"total_rim_samples"`
	CenterSummaries     []AuditClusterSummary `json:"center_summaries"`
	TopImpostors        []ImpostorAlert       `json:"top_impostors,omitempty"`
	ContrastiveFeatures []FeatureContrast     `json:"contrastive_features,omitempty"`
	RimClusters         ClusterReport         `json:"rim_clusters"`
}

// AuditClusters2x audits 128d PVec2x samples against refModel's learned quality centers to
// detect cross-class impostors, rim/boundary outliers, contrastive feature drift, and novel sub-genres.
// labels may be nil or empty for purely unsupervised rim-cluster auditing.
func AuditClusters2x(rawVecs []PVec2x, labels []string, refModel *Model, cfg ClusterAuditConfig) ClusterAuditReport {
	slices := make([][]float32, len(rawVecs))
	for i := range rawVecs {
		v := rawVecs[i]
		slices[i] = v[:]
	}
	return AuditClustersSlices(slices, labels, refModel, cfg)
}

// AuditClustersSlices audits dynamic-dimension vectors (64/128/256d) against refModel's quality centers.
func AuditClustersSlices(rawVecs [][]float32, labels []string, refModel *Model, cfg ClusterAuditConfig) ClusterAuditReport {
	n := len(rawVecs)
	if n == 0 || refModel == nil || len(refModel.Classes) == 0 {
		return ClusterAuditReport{TotalSamples: n}
	}
	if cfg.TopFeatureCount <= 0 {
		cfg.TopFeatureCount = 5
	}
	if cfg.RimQuantile <= 0.5 || cfg.RimQuantile >= 1.0 {
		cfg.RimQuantile = 0.90
	}
	if cfg.MaxImpostors <= 0 {
		cfg.MaxImpostors = 32
	}
	if cfg.MaxContrastDims <= 0 {
		cfg.MaxContrastDims = 12
	}
	if cfg.MaxNovelClusters <= 0 {
		cfg.MaxNovelClusters = 16
	}
	if cfg.RimClusterThresh <= 0 {
		cfg.RimClusterThresh = 0.78
	}

	D := refModel.effectiveDim()
	fw := refModel.FeatureWeights
	if len(fw) < D {
		fw = make([]float32, D)
		for i := range fw {
			fw[i] = 1
		}
	}

	numC := len(refModel.Classes)
	labelToCI := make(map[string]int, numC)
	totalCenters := 0
	centerBase := make([]int, numC+1)
	for ci, ce := range refModel.Classes {
		labelToCI[ce.Meta.Name] = ci
		centerBase[ci] = totalCenters
		totalCenters += len(ce.Prototypes)
	}
	centerBase[numC] = totalCenters
	if totalCenters == 0 {
		return ClusterAuditReport{TotalSamples: n}
	}

	centerSims := make([][]float32, totalCenters)
	centerImpostors := make([]int, totalCenters)
	centerMinSim := make([]float32, totalCenters)
	centerSumSim := make([]float64, totalCenters)
	for k := range centerMinSim {
		centerMinSim[k] = 2.0
	}

	sampleCenter := make([]int, n)
	sampleSim := make([]float32, n)
	isImpostor := make([]bool, n)
	var impostors []ImpostorAlert

	var rawBuf [DimPVec4x]float32
	var uBuf [DimPVec4x]float32
	raw := rawBuf[:D]
	u := uBuf[:D]

	hasLabels := len(labels) == n
	for i := 0; i < n; i++ {
		clear(raw)
		copy(raw, rawVecs[i][:minInt(len(rawVecs[i]), D)])
		TierUnitInto(u, raw)

		bestCI, bestPI := 0, 0
		bestSim := float32(-2.0)
		ownSim := float32(-1.0)
		trueCI := -1
		if hasLabels {
			if ci, ok := labelToCI[labels[i]]; ok {
				trueCI = ci
			}
		}

		for ci := range refModel.Classes {
			protos := refModel.Classes[ci].Prototypes
			for pi := range protos {
				sim := WeightedActiveCosine(u, protos[pi].UnitCenter[:D], fw[:D])
				if sim > bestSim {
					bestSim = sim
					bestCI = ci
					bestPI = pi
				}
				if ci == trueCI && sim > ownSim {
					ownSim = sim
				}
			}
		}

		flatID := centerBase[bestCI] + bestPI
		sampleCenter[i] = flatID
		sampleSim[i] = bestSim
		centerSims[flatID] = append(centerSims[flatID], bestSim)
		centerSumSim[flatID] += float64(bestSim)
		if bestSim < centerMinSim[flatID] {
			centerMinSim[flatID] = bestSim
		}

		if hasLabels && trueCI >= 0 && bestCI != trueCI {
			isImpostor[i] = true
			centerImpostors[flatID]++
			impostors = append(impostors, ImpostorAlert{
				SampleIdx:    i,
				TrueLabel:    labels[i],
				NearestClass: refModel.Classes[bestCI].Meta.Name,
				NearestProto: bestPI,
				NearestSim:   bestSim,
				OwnSim:       ownSim,
				Margin:       bestSim - ownSim,
			})
		}
	}

	// Compute per-center rim threshold (farthest (1 - RimQuantile) tail)
	centerRimCut := make([]float32, totalCenters)
	for k := 0; k < totalCenters; k++ {
		sims := centerSims[k]
		if len(sims) == 0 {
			continue
		}
		cp := make([]float32, len(sims))
		copy(cp, sims)
		sort.Slice(cp, func(a, b int) bool { return cp[a] < cp[b] })
		idx := int(float64(len(cp)-1) * (1.0 - cfg.RimQuantile))
		if idx < 0 {
			idx = 0
		}
		centerRimCut[k] = cp[idx]
	}

	// Collect rim/boundary & impostor samples for unsupervised sub-clustering and contrastive analysis
	centerRimCnt := make([]int, totalCenters)
	var rimVecs [][]float32
	impMean := make([]float64, D)
	cleanMean := make([]float64, D)
	impCnt := 0
	cleanCnt := 0
	totalRim := 0

	for i := 0; i < n; i++ {
		k := sampleCenter[i]
		isRim := len(centerSims[k]) >= 3 && sampleSim[i] <= centerRimCut[k]
		if isRim {
			centerRimCnt[k]++
			totalRim++
		}
		if isRim || isImpostor[i] {
			if len(rimVecs) < 2048 {
				rimVecs = append(rimVecs, rawVecs[i])
			}
		}
		useAsAnom := isImpostor[i] || (!hasLabels && isRim)
		rv := rawVecs[i]
		lim := minInt(len(rv), D)
		if useAsAnom {
			impCnt++
			for d := 0; d < lim; d++ {
				impMean[d] += float64(rv[d])
			}
		} else {
			cleanCnt++
			for d := 0; d < lim; d++ {
				cleanMean[d] += float64(rv[d])
			}
		}
	}

	// Build CenterSummaries
	summaries := make([]AuditClusterSummary, 0, totalCenters)
	for ci, ce := range refModel.Classes {
		for pi, pr := range ce.Prototypes {
			flatID := centerBase[ci] + pi
			cnt := len(centerSims[flatID])
			meanS := float32(0)
			minS := float32(0)
			if cnt > 0 {
				meanS = float32(centerSumSim[flatID] / float64(cnt))
				minS = centerMinSim[flatID]
			}
			summaries = append(summaries, AuditClusterSummary{
				Class:         ce.Meta.Name,
				ProtoIdx:      pi,
				Count:         cnt,
				MeanSim:       meanS,
				MinSim:        minS,
				RimCount:      centerRimCnt[flatID],
				ImpostorCount: centerImpostors[flatID],
				TopWhiteBox:   ExplainSlice(pr.RawMean, cfg.TopFeatureCount),
			})
		}
	}

	// Sort TopImpostors by highest cross-class intrusion margin
	sort.Slice(impostors, func(a, b int) bool {
		if impostors[a].Margin != impostors[b].Margin {
			return impostors[a].Margin > impostors[b].Margin
		}
		return impostors[a].NearestSim > impostors[b].NearestSim
	})
	totalImp := len(impostors)
	if len(impostors) > cfg.MaxImpostors {
		impostors = impostors[:cfg.MaxImpostors]
	}

	// Compute ContrastiveFeatures between impostors (or rim samples if unlabeled) vs clean samples
	var contrasts []FeatureContrast
	if impCnt > 0 && cleanCnt > 0 {
		for d := 0; d < D && d < len(allDimSpecs); d++ {
			im := impMean[d] / float64(impCnt)
			cm := cleanMean[d] / float64(cleanCnt)
			delta := im - cm
			if math.Abs(delta) < 0.01 {
				continue
			}
			sp := allDimSpecs[d]
			contrasts = append(contrasts, FeatureContrast{
				DimIdx:       d,
				Name:         sp.Name,
				CNName:       sp.CNName,
				Kind:         sp.Kind,
				ImpostorMean: float32(im),
				CleanMean:    float32(cm),
				Delta:        float32(delta),
			})
		}
		sort.Slice(contrasts, func(a, b int) bool {
			return math.Abs(float64(contrasts[a].Delta)) > math.Abs(float64(contrasts[b].Delta))
		})
		if len(contrasts) > cfg.MaxContrastDims {
			contrasts = contrasts[:cfg.MaxContrastDims]
		}
	}

	var rimReport ClusterReport
	if len(rimVecs) >= 2 {
		rcfg := DefaultClusterConfig(refModel.Space)
		rcfg.InputDim = D
		rcfg.MaxClusters = cfg.MaxNovelClusters
		rcfg.SimilarityThreshold = cfg.RimClusterThresh
		rcfg.MinClusterSize = 2
		rimReport = ClusterAndTagSlices(rimVecs, refModel, rcfg)
	}

	return ClusterAuditReport{
		TotalSamples:        n,
		TotalImpostors:      totalImp,
		TotalRimSamples:     totalRim,
		CenterSummaries:     summaries,
		TopImpostors:        impostors,
		ContrastiveFeatures: contrasts,
		RimClusters:         rimReport,
	}
}

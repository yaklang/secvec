package main

import (
	"hash/fnv"
	"sort"
	"strings"

	"github.com/yaklang/secvec"
)

// Treat mutations and mirrored paths within a GitHub repository as one source. This
// also groups polymorphic source fields whose file paths were truncated at collection.
func sourceGroup(source string) string {
	source = strings.TrimSuffix(strings.TrimSpace(source), "#mut")
	source = strings.TrimPrefix(source, "polymorphic:")
	for _, prefix := range []string{"gh:", "github:"} {
		if path, ok := strings.CutPrefix(source, prefix); ok {
			parts := strings.SplitN(path, "/", 3)
			if len(parts) >= 2 {
				return "github:" + strings.ToLower(parts[0]+"/"+parts[1])
			}
		}
	}
	return source
}

func sourceSample(label string, v []float32, hard bool, source string) secvec.Sample {
	s := secvec.NewSampleSlice(label, v, hard)
	s.GroupKey = sourceGroup(source)
	return s
}

// Within each class reserve a row per source when possible, then distribute the
// remaining slots proportionally to unused rows. A large upstream file can no
// longer stride past an entire small source.
func capTrainingClasses(byClass map[string][]secvec.Sample, limit int) []secvec.Sample {
	classes := make([]string, 0, len(byClass))
	for label := range byClass {
		classes = append(classes, label)
	}
	sort.Strings(classes)
	var result []secvec.Sample
	for _, label := range classes {
		rows := byClass[label]
		if limit <= 0 || len(rows) <= limit {
			result = append(result, rows...)
			continue
		}
		bySource := make(map[string][]secvec.Sample)
		var sources []string
		for _, row := range rows {
			if _, exists := bySource[row.GroupKey]; !exists {
				sources = append(sources, row.GroupKey)
			}
			bySource[row.GroupKey] = append(bySource[row.GroupKey], row)
		}
		sort.Strings(sources)
		if len(sources) >= limit {
			for i := 0; i < limit; i++ {
				source := sources[i*len(sources)/limit]
				group := bySource[source]
				result = append(result, group[len(group)/2])
			}
			continue
		}
		remainingSlots := int64(limit - len(sources))
		remainingRows := int64(len(rows) - len(sources))
		var consumed, allocated int64
		for _, source := range sources {
			group := bySource[source]
			consumed += int64(len(group) - 1)
			next := consumed * remainingSlots / remainingRows
			quota := 1 + int(next-allocated)
			allocated = next
			for i := 0; i < quota; i++ {
				result = append(result, group[i*len(group)/quota])
			}
		}
	}
	return result
}

// Reserve complete training sources for calibration. Discard candidates whose
// 128d input is also represented in the retained training partition.
// With independent reviewed rows, augment only from built-in seed groups.
func splitTrainingCalibration(samples, reviewed []secvec.Sample) (train, cal []secvec.Sample) {
	seen := make(map[secvec.PVec2x]bool)
	for _, s := range samples {
		h := fnv.New64a()
		h.Write([]byte(s.GroupKey))
		if !s.LexicalOnly && s.GroupKey != "" && (len(reviewed) == 0 || strings.HasPrefix(s.GroupKey, "builtin:")) && h.Sum64()%10 == 0 {
			cal = append(cal, s)
		} else {
			train = append(train, s)
			seen[input128(s)] = true
		}
	}
	// loadReviewedCorpus has checked the independent review rows against
	// training. Preserve their original multiplicity and sampling weights.
	kept := append([]secvec.Sample(nil), reviewed...)
	for _, s := range reviewed {
		seen[input128(s)] = true
	}
	for _, s := range cal {
		v := input128(s)
		if !seen[v] {
			kept = append(kept, s)
			seen[v] = true
		}
	}
	return train, kept
}

package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/yaklang/secvec"
)

func scanCorpus(path string, visit func(externalOODTrainEntry) error) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 8*1024*1024)
	line := 0
	for scanner.Scan() {
		line++
		if len(bytes.TrimSpace(scanner.Bytes())) == 0 {
			continue
		}
		var row externalOODTrainEntry
		if err := json.Unmarshal(scanner.Bytes(), &row); err != nil {
			return fmt.Errorf("%s:%d: %w", path, line, err)
		}
		if err := visit(row); err != nil {
			return fmt.Errorf("%s:%d: %w", path, line, err)
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("%s:%d: %w", path, line+1, err)
	}
	return nil
}

func isTrainingSplit(split string) bool {
	return split == "" || split == "train" || split == "wild_train"
}

func contentKey(payload string) [32]byte {
	if decoded, err := url.PathUnescape(payload); err == nil {
		payload = decoded
	}
	return sha256.Sum256([]byte(payload))
}

type reviewLabel struct {
	label string
	split string
}

func (r reviewLabel) conflicts(other reviewLabel) bool {
	return r.split != other.split || (r.split == "train" && r.label != other.label)
}

func input128(s secvec.Sample) (v secvec.PVec2x) {
	if len(s.VecSlice) > 0 {
		copy(v[:], s.VecSlice)
	} else {
		copy(v[:], s.Vec[:])
	}
	return v
}

// Reviewed rows carry independent labels, including cases that the feature-based hygiene
// filters reject. Check their provenance before adding training or calibration inputs.
func loadReviewedCorpus(path string, references []string, train, holdout []secvec.Sample) ([]secvec.Sample, []secvec.Sample, error) {
	labels := make(map[string]bool)
	for _, label := range append(secvec.AllAttackPayloadClasses(), secvec.AllBenignPayloadClasses()...) {
		labels[label] = true
	}
	sources := make(map[string]string)
	content := make(map[[32]byte]reviewLabel)
	vectors := make(map[secvec.PVec2x]reviewLabel)
	var reviewed, calibration []secvec.Sample
	err := scanCorpus(path, func(row externalOODTrainEntry) error {
		if row.IsNeedle {
			return nil
		}
		source := sourceGroup(row.Source)
		if source == "" || strings.TrimSpace(row.Payload) == "" || !labels[row.Label] {
			return fmt.Errorf("expected a source, payload and known payload family, got label %q", row.Label)
		}
		if row.Split != "train" && row.Split != "calibration" {
			return fmt.Errorf("expected train or calibration split, got %q", row.Split)
		}
		if other, ok := sources[source]; ok && other != row.Split {
			return fmt.Errorf("source %q occurs in both %s and %s", source, other, row.Split)
		}
		sources[source] = row.Split
		target := reviewLabel{row.Label, row.Split}
		key := contentKey(row.Payload)
		vector := secvec.EmbedPayload2xString(row.Payload)
		oldText, seenText := content[key]
		oldVector, seenVector := vectors[vector]
		if (seenText && oldText.conflicts(target)) || (seenVector && oldVector.conflicts(target)) {
			return fmt.Errorf("reviewed input has conflicting splits or labels at %q", row.ID)
		}
		content[key], vectors[vector] = target, target
		if row.Split == "train" && (seenText || seenVector) {
			return nil
		}
		sample := secvec.NewSampleSlice(row.Label, vector[:], row.IsHardNegative)
		sample.RawPayload = []byte(row.Payload)
		sample.GroupKey = source
		if row.Split == "train" {
			reviewed = append(reviewed, sample)
		} else {
			calibration = append(calibration, sample)
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	if len(reviewed)+len(calibration) == 0 {
		return nil, nil, fmt.Errorf("%s: no reviewed records", path)
	}

	for _, reference := range references {
		err := scanCorpus(reference, func(row externalOODTrainEntry) error {
			source := sourceGroup(row.Source)
			split := sources[source]
			refTrain := isTrainingSplit(row.Split)
			if split != "" && (split == "calibration" || !refTrain) {
				return fmt.Errorf("source %q overlaps reviewed %s and reference split %q", source, split, row.Split)
			}
			if other, ok := content[contentKey(row.Payload)]; ok {
				if other.split == "calibration" || !refTrain {
					return fmt.Errorf("normalized payload %q overlaps reviewed %s and reference split %q", row.ID, other.split, row.Split)
				}
			}
			if !refTrain {
				if _, ok := vectors[secvec.EmbedPayload2xString(row.Payload)]; ok {
					return fmt.Errorf("model input %q overlaps reviewed data and reference split %q", row.ID, row.Split)
				}
			}
			return nil
		})
		if err != nil {
			return nil, nil, err
		}
	}
	for _, s := range holdout {
		if _, present := sources[sourceGroup(s.GroupKey)]; present {
			return nil, nil, fmt.Errorf("reviewed source %q overlaps the built-in holdout", s.GroupKey)
		}
		if _, ok := vectors[input128(s)]; ok {
			return nil, nil, fmt.Errorf("reviewed input overlaps the built-in holdout")
		}
	}
	existing := make(map[secvec.PVec2x]bool)
	for _, s := range train {
		if sources[sourceGroup(s.GroupKey)] == "calibration" {
			return nil, nil, fmt.Errorf("calibration source %q overlaps training", s.GroupKey)
		}
		v := input128(s)
		target, ok := vectors[v]
		if !ok {
			continue
		}
		if target.split == "calibration" || target.label != s.Label {
			return nil, nil, fmt.Errorf("reviewed %s label %q overlaps training label %q", target.split, target.label, s.Label)
		}
		existing[v] = true
	}
	unique := reviewed[:0]
	for _, s := range reviewed {
		if !existing[input128(s)] {
			unique = append(unique, s)
		}
	}
	return unique, calibration, nil
}

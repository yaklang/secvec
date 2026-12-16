package main

import (
	"fmt"

	"github.com/yaklang/secvec"
)

// Counts retain the original denominators, including duplicate records,
// reviews and incomplete scans. Only a positive decision earns a hit.
type decisionCounts struct {
	Detected    int `json:"detected"`
	ExactFamily int `json:"exact_family"`
	FalseAlerts int `json:"false_alerts"`
	Needles     int `json:"needles_detected"`
}

type decisionAudit struct {
	Split            string         `json:"split"`
	SHA256           string         `json:"selected_jsonl_sha256"` // Selected lines in input order, with LF.
	Attacks          int            `json:"attacks"`
	Benign           int            `json:"benign"`
	Needles          int            `json:"needles"`
	Classifier       decisionCounts `json:"predict_payload_2x"`
	Document         decisionCounts `json:"detect_payload"`
	ClassifierOnly   int            `json:"classifier_only_tp"`
	DocumentOnly     int            `json:"document_only_tp"`
	ReviewAttack     int            `json:"review_attack"`
	ReviewBenign     int            `json:"review_benign"`
	Incomplete       int            `json:"incomplete"`
	InputBytes       int64          `json:"input_bytes"`
	ScannedBytes     int64          `json:"scanned_bytes"`
	NeedlesLocalized int            `json:"needle_alerts_overlapping_evidence"`
}

func overlapsNeedle(r wildRecord, start, end int) bool {
	return 0 <= start && start < end && end <= len(r.Payload) &&
		0 <= r.NeedleStart && r.NeedleStart < r.NeedleEnd && r.NeedleEnd <= len(r.Payload) &&
		start < r.NeedleEnd && end > r.NeedleStart
}

func (c *decisionCounts) positive(r wildRecord, attack bool, family string) {
	if !attack {
		c.FalseAlerts++
		return
	}
	c.Detected++
	if family == r.Label {
		c.ExactFamily++
	}
	if r.IsNeedle {
		c.Needles++
	}
}

func (a *decisionAudit) observe(r wildRecord, attack bool, p secvec.Prediction, d secvec.PayloadDetection) error {
	if r.IsNeedle && (!attack || !overlapsNeedle(r, 0, len(r.Payload))) {
		return fmt.Errorf("invalid needle annotation in record %q", r.ID)
	}
	a.InputBytes += int64(len(r.Payload))
	a.ScannedBytes += int64(d.ScannedBytes)
	if d.Incomplete {
		a.Incomplete++
	}
	if p.IsAttack {
		a.Classifier.positive(r, attack, p.Label)
	}
	if d.Alert {
		a.Document.positive(r, attack, d.Family)
	}
	if !attack {
		a.Benign++
		if d.Review {
			a.ReviewBenign++
		}
		return nil
	}
	a.Attacks++
	if d.Review {
		a.ReviewAttack++
	}
	if p.IsAttack && !d.Alert {
		a.ClassifierOnly++
	}
	if d.Alert && !p.IsAttack {
		a.DocumentOnly++
	}
	if r.IsNeedle {
		a.Needles++
		e := d.Evidence
		if d.Alert && e.Localized && overlapsNeedle(r, e.ByteStart, e.ByteEnd) {
			a.NeedlesLocalized++
		}
	}
	return nil
}

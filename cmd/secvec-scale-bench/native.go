package main

import (
	"crypto/sha256"
	"fmt"

	sv "github.com/yaklang/secvec"
)

func nativeHash(m *sv.Model) (string, error) {
	b, err := m.MarshalBinary()
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(b)), nil
}

func native(v sv.PayloadDetection) observation {
	return observation{
		Alert: v.Alert, Review: v.Review, Incomplete: v.Incomplete, Segments: v.Segments, Payload: v.ScannedBytes,
		Source: string(v.Source), Family: v.Family, Score: float64(v.Risk), Index: v.Evidence.Index, Start: v.Evidence.ByteStart, End: v.Evidence.ByteEnd,
	}
}

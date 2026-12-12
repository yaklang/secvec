//go:build secvec_training

package main

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"

	"github.com/yaklang/secvec"
)

// Freeze membership without redistributing samples. The mask applies
// only to the specified ordering and hash of the entire training split.
//
//go:embed v1.json
var release []byte

//go:embed v2.json
var releaseV2 []byte

type seedManifest struct {
	Builtin struct {
		Rows   int    `json:"rows"`
		SHA256 string `json:"sha256"`
		Mask   []byte `json:"mask_lsb_first"`
	} `json:"builtin"`
	Receipt struct {
		Sources []struct {
			SHA256 string `json:"sha256"`
		} `json:"sources"`
	} `json:"receipt"`
}

func builtinSeed(dst io.Writer, manifest []byte) error {
	return builtinSelection(dst, manifest, false)
}

// Weights are training metadata. They never enter the encoder or the
// detector. Emit family names only after verifying the selected frames.
func builtinSelection(dst io.Writer, manifest []byte, families bool) error {
	var v seedManifest
	if err := json.Unmarshal(manifest, &v); err != nil {
		return err
	}
	seed := v.Builtin
	if seed.Rows <= 0 || len(seed.Mask) != (seed.Rows+7)/8 || len(v.Receipt.Sources) == 0 {
		return errors.New("invalid selection manifest")
	}
	samples := secvec.BuildBuiltinPayloadCorpus()
	sort.Slice(samples, func(i, j int) bool {
		a, b := samples[i], samples[j]
		if a.GroupKey != b.GroupKey {
			return a.GroupKey < b.GroupKey
		}
		if a.Label != b.Label {
			return a.Label < b.Label
		}
		return bytes.Compare(a.RawPayload, b.RawPayload) < 0
	})
	digest := sha256.New()
	var buf bytes.Buffer
	labels := make(map[int]string)
	n := 0
	for _, s := range samples {
		if len(s.RawPayload) == 0 {
			continue
		}
		if n >= seed.Rows {
			return errors.New("excess rows in built-in corpus")
		}
		var h [9]byte
		binary.BigEndian.PutUint32(h[:4], uint32(n))
		if secvec.LookupClassMeta(s.Label).IsAttack {
			h[4] = 1
		}
		binary.BigEndian.PutUint32(h[5:], uint32(len(s.RawPayload)))
		digest.Write(h[:])
		digest.Write(s.RawPayload)
		if seed.Mask[n/8]&(1<<(n%8)) != 0 {
			buf.Write(h[:])
			buf.Write(s.RawPayload)
			if families && h[4] == 1 {
				labels[n] = s.Label
			}
		}
		n++
	}
	if n != seed.Rows || fmt.Sprintf("%x", digest.Sum(nil)) != seed.SHA256 ||
		fmt.Sprintf("%x", sha256.Sum256(buf.Bytes())) != v.Receipt.Sources[0].SHA256 {
		return errors.New("built-in training corpus or selection changed")
	}
	if families {
		return json.NewEncoder(dst).Encode(labels)
	}
	_, err := buf.WriteTo(dst)
	return err
}

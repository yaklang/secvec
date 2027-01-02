//go:build secvec_accuracy_wip

package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestExtractIsolation(t *testing.T) {
	train := sample("train", "one.test", "/orders/123456", "q=first")
	for _, tc := range []struct {
		want string
		ex   example
	}{
		{"overlap (host)", sample("validation", "ONE.TEST.:443", "/next", "q=next")},
		{"overlap (route)", sample("validation", "two.test", "/orders/789012", "q=other")},
		{"overlap (value)", sample("calibration", "two.test", "/find", "q=first")},
		{"overlap (value)", sample("validation", "two.test", "/find", "q=f%69rst")},
		{"missing target", sample("train", "one.test", "/view", "other=foo")},
		{"unknown label", sample("test", "one.test", "/view", "q=foo")},
	} {
		var out bytes.Buffer
		if err := extract(records(train, tc.ex), &out); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("wanted %s, got %v", tc.want, err)
		}
	}
	if err := extract(strings.NewReader("{"), new(bytes.Buffer)); err == nil {
		t.Fatal("accepted broken JSON")
	}
}

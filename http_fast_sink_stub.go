//go:build !minirehs_regions

package secvec

type fastFieldHook struct{}

func (*fastFieldHook) canDelayLiveSketch() bool { return false }

//go:build minirehs_regions && !darwin && !linux

package offline

// ProcessUsage reports process CPU time and peak resident size when available.
func ProcessUsage() (int64, int64, bool) { return 0, 0, false }

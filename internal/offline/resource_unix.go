//go:build minirehs_regions && (darwin || linux)

package offline

import (
	"runtime"
	"syscall"
)

// ProcessUsage reports process CPU time and peak resident size when available.
func ProcessUsage() (cpuNS int64, peakRSS int64, ok bool) {
	var usage syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &usage) != nil {
		return 0, 0, false
	}
	rss := int64(usage.Maxrss)
	if runtime.GOOS == "linux" {
		rss *= 1024
	}
	return usage.Utime.Nano() + usage.Stime.Nano(), rss, true
}

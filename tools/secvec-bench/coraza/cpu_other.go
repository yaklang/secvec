//go:build !linux && !darwin && !freebsd

package main

func cpuNS() int64 { return -1 }

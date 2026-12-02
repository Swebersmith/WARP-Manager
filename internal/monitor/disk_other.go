//go:build !linux

package monitor

func readDiskUsage(_ string) (total uint64, used uint64, pct float64) {
	return 0, 0, 0
}

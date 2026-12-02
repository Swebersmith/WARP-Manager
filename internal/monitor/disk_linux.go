//go:build linux

package monitor

import "syscall"

func readDiskUsage(path string) (total uint64, used uint64, pct float64) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0, 0
	}
	total = st.Blocks * uint64(st.Bsize)
	avail := st.Bavail * uint64(st.Bsize)
	if total >= avail {
		used = total - avail
	}
	if total > 0 {
		pct = float64(used) / float64(total) * 100.0
	}
	return total, used, pct
}

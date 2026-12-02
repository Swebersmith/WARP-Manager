package monitor

import (
	"bufio"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ProcessStat describes resource usage of a key service process.
type ProcessStat struct {
	Name    string  `json:"name"`
	PID     int     `json:"pid"`
	Running bool    `json:"running"`
	RSSMB   float64 `json:"rss_mb"`
}

// TrafficInfo reports host NIC traffic counters and honestly states whether per-egress split is available.
type TrafficInfo struct {
	TotalRxBytes         uint64  `json:"total_rx_bytes"`
	TotalTxBytes         uint64  `json:"total_tx_bytes"`
	RxBytesPerSec        float64 `json:"rx_bytes_per_sec"`
	TxBytesPerSec        float64 `json:"tx_bytes_per_sec"`
	EgressSplitSupported bool    `json:"egress_split_supported"`
	EgressSplitNote      string  `json:"egress_split_note"`
}

// Snapshot is a point-in-time system resource report.
type Snapshot struct {
	Platform      string        `json:"platform"`
	CPUPercent    float64       `json:"cpu_percent"`
	CPUCores      int           `json:"cpu_cores"`
	MemTotalMB    float64       `json:"mem_total_mb"`
	MemUsedMB     float64       `json:"mem_used_mb"`
	MemPercent    float64       `json:"mem_percent"`
	SwapTotalMB   float64       `json:"swap_total_mb"`
	SwapUsedMB    float64       `json:"swap_used_mb"`
	DiskTotalGB   float64       `json:"disk_total_gb"`
	DiskUsedGB    float64       `json:"disk_used_gb"`
	DiskPercent   float64       `json:"disk_percent"`
	Load1         float64       `json:"load_1"`
	Load5         float64       `json:"load_5"`
	Load15        float64       `json:"load_15"`
	UptimeSeconds uint64        `json:"uptime_seconds"`
	Traffic       TrafficInfo   `json:"traffic"`
	Processes     []ProcessStat `json:"processes"`
	PanelAllocMB  float64       `json:"panel_alloc_mb"`
	SampledAt     time.Time     `json:"sampled_at"`
}

// Collector collects low-overhead Linux /proc metrics on demand.
type Collector struct {
	mu           sync.Mutex
	prevCPUTotal uint64
	prevCPUIdle  uint64
	prevNetRx    uint64
	prevNetTx    uint64
	prevSampleAt time.Time
}

// NewCollector creates a lightweight system metrics collector.
func NewCollector() *Collector {
	c := &Collector{}
	// Seed initial CPU & Net deltas without blocking.
	c.prevCPUTotal, c.prevCPUIdle = readCPUStat()
	c.prevNetRx, c.prevNetTx = readNetDevTotals()
	c.prevSampleAt = time.Now()
	return c
}

// Sample gathers current system metrics on demand (no heavy background polling).
func (c *Collector) Sample() Snapshot {
	now := time.Now()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	snap := Snapshot{
		Platform:     runtime.GOOS + "/" + runtime.GOARCH,
		CPUCores:     runtime.NumCPU(),
		PanelAllocMB: float64(ms.Alloc) / (1024 * 1024),
		SampledAt:    now.UTC(),
		Traffic: TrafficInfo{
			EgressSplitSupported: false,
			EgressSplitNote:      "Per-outbound (WARP vs Native) byte split is not natively exposed by Hysteria2 without external trafficStats/eBPF; showing host NIC totals only.",
		},
	}

	c.mu.Lock()
	elapsed := now.Sub(c.prevSampleAt).Seconds()
	curTotal, curIdle := readCPUStat()
	if curTotal > c.prevCPUTotal {
		dTotal := curTotal - c.prevCPUTotal
		dIdle := curIdle - c.prevCPUIdle
		if dTotal > 0 {
			snap.CPUPercent = float64(dTotal-dIdle) / float64(dTotal) * 100.0
		}
	}
	c.prevCPUTotal, c.prevCPUIdle = curTotal, curIdle

	curRx, curTx := readNetDevTotals()
	snap.Traffic.TotalRxBytes = curRx
	snap.Traffic.TotalTxBytes = curTx
	if elapsed > 0.2 && c.prevNetRx > 0 {
		if curRx >= c.prevNetRx {
			snap.Traffic.RxBytesPerSec = float64(curRx-c.prevNetRx) / elapsed
		}
		if curTx >= c.prevNetTx {
			snap.Traffic.TxBytesPerSec = float64(curTx-c.prevNetTx) / elapsed
		}
	}
	c.prevNetRx, c.prevNetTx = curRx, curTx
	c.prevSampleAt = now
	c.mu.Unlock()

	memTotal, memAvail, swapTotal, swapFree := readMemInfo()
	snap.MemTotalMB = float64(memTotal) / 1024.0
	if memTotal >= memAvail {
		snap.MemUsedMB = float64(memTotal-memAvail) / 1024.0
	}
	if memTotal > 0 {
		snap.MemPercent = snap.MemUsedMB / snap.MemTotalMB * 100.0
	}
	snap.SwapTotalMB = float64(swapTotal) / 1024.0
	if swapTotal >= swapFree {
		snap.SwapUsedMB = float64(swapTotal-swapFree) / 1024.0
	}

	diskTotal, diskUsed, diskPct := readDiskUsage("/")
	snap.DiskTotalGB = float64(diskTotal) / (1024 * 1024 * 1024)
	snap.DiskUsedGB = float64(diskUsed) / (1024 * 1024 * 1024)
	snap.DiskPercent = diskPct

	snap.Load1, snap.Load5, snap.Load15 = readLoadAvg()
	snap.UptimeSeconds = readUptime()
	snap.Processes = readTrackedProcesses()

	return snap
}

func readCPUStat() (total, idle uint64) {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return 0, 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	if !sc.Scan() {
		return 0, 0
	}
	fields := strings.Fields(sc.Text())
	if len(fields) < 5 || fields[0] != "cpu" {
		return 0, 0
	}
	for i := 1; i < len(fields); i++ {
		v, _ := strconv.ParseUint(fields[i], 10, 64)
		total += v
		if i == 4 || i == 5 { // idle + iowait
			idle += v
		}
	}
	return total, idle
}

func readMemInfo() (memTotalKB, memAvailKB, swapTotalKB, swapFreeKB uint64) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		v, _ := strconv.ParseUint(fields[1], 10, 64)
		switch fields[0] {
		case "MemTotal:":
			memTotalKB = v
		case "MemAvailable:":
			memAvailKB = v
		case "SwapTotal:":
			swapTotalKB = v
		case "SwapFree:":
			swapFreeKB = v
		}
	}
	return
}

func readLoadAvg() (l1, l5, l15 float64) {
	b, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return
	}
	fields := strings.Fields(string(b))
	if len(fields) >= 3 {
		l1, _ = strconv.ParseFloat(fields[0], 64)
		l5, _ = strconv.ParseFloat(fields[1], 64)
		l15, _ = strconv.ParseFloat(fields[2], 64)
	}
	return
}

func readUptime() uint64 {
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(b))
	if len(fields) == 0 {
		return 0
	}
	sec, _ := strconv.ParseFloat(fields[0], 64)
	return uint64(sec)
}

func readNetDevTotals() (rx, tx uint64) {
	f, err := os.Open("/proc/net/dev")
	if err != nil {
		return 0, 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		iface, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		iface = strings.TrimSpace(iface)
		if iface == "lo" || strings.HasPrefix(iface, "docker") || strings.HasPrefix(iface, "veth") || strings.HasPrefix(iface, "br-") {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) < 9 {
			continue
		}
		r, _ := strconv.ParseUint(fields[0], 10, 64)
		t, _ := strconv.ParseUint(fields[8], 10, 64)
		rx += r
		tx += t
	}
	return rx, tx
}

func readTrackedProcesses() []ProcessStat {
	targets := []struct {
		label string
		match []string
	}{
		{label: "hysteria2", match: []string{"hysteria"}},
		{label: "warp-svc", match: []string{"warp-svc"}},
		{label: "usque", match: []string{"usque"}},
		{label: "warp-manager", match: []string{"warp-manager-se", "warp-manager-server"}},
	}

	found := make(map[string]ProcessStat, len(targets))
	for _, t := range targets {
		found[t.label] = ProcessStat{Name: t.label}
	}

	// Always record self RSS if /proc/self/status is readable.
	selfPID := os.Getpid()
	if rss := readProcRSSMB(selfPID); rss > 0 {
		found["warp-manager"] = ProcessStat{
			Name:    "warp-manager",
			PID:     selfPID,
			Running: true,
			RSSMB:   rss,
		}
	}

	entries, err := os.ReadDir("/proc")
	if err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			pid, err := strconv.Atoi(e.Name())
			if err != nil || pid <= 0 {
				continue
			}
			commBytes, err := os.ReadFile(filepath.Join("/proc", e.Name(), "comm"))
			if err != nil {
				continue
			}
			comm := strings.TrimSpace(string(commBytes))
			for _, t := range targets {
				if t.label == "warp-manager" && found["warp-manager"].Running {
					continue
				}
				for _, m := range t.match {
					if comm == m {
						cur := found[t.label]
						cur.Running = true
						if cur.PID == 0 {
							cur.PID = pid
						}
						cur.RSSMB += readProcRSSMB(pid)
						found[t.label] = cur
						break
					}
				}
			}
		}
	}

	out := make([]ProcessStat, 0, len(targets))
	for _, t := range targets {
		out = append(out, found[t.label])
	}
	return out
}

func readProcRSSMB(pid int) float64 {
	f, err := os.Open(filepath.Join("/proc", strconv.Itoa(pid), "status"))
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "VmRSS:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				kb, _ := strconv.ParseUint(fields[1], 10, 64)
				return float64(kb) / 1024.0
			}
		}
	}
	return 0
}

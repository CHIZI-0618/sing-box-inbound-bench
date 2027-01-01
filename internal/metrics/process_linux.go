//go:build linux || android

package metrics

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

type ProcessSnapshot struct {
	IOUnavailable         bool             `json:"io_unavailable,omitempty"`
	UserTicks             uint64           `json:"user_ticks"`
	SystemTicks           uint64           `json:"system_ticks"`
	RunNanoseconds        uint64           `json:"run_nanoseconds"`
	ReadBytes             uint64           `json:"read_bytes"`
	WriteBytes            uint64           `json:"write_bytes"`
	RSSBytes              uint64           `json:"rss_bytes"`
	PSSBytes              uint64           `json:"pss_bytes"`
	USSBytes              uint64           `json:"uss_bytes"`
	HighWaterRSSBytes     uint64           `json:"high_water_rss_bytes"`
	SwapBytes             uint64           `json:"swap_bytes"`
	MinorFaults           uint64           `json:"minor_faults"`
	MajorFaults           uint64           `json:"major_faults"`
	VoluntarySwitches     uint64           `json:"voluntary_switches"`
	InvoluntarySwitches   uint64           `json:"involuntary_switches"`
	Threads               uint64           `json:"threads"`
	FileDescriptors       uint64           `json:"file_descriptors"`
	SocketFileDescriptors uint64           `json:"socket_file_descriptors"`
	BPFProgramDescriptors uint64           `json:"bpf_program_descriptors"`
	BPFLinkDescriptors    uint64           `json:"bpf_link_descriptors"`
	BPFMapMemlockBytes    uint64           `json:"bpf_map_memlock_bytes"`
	BPFMaps               []BPFMapSnapshot `json:"bpf_maps,omitempty"`
}

type BPFMapSnapshot struct {
	ID         uint64 `json:"id"`
	Type       uint64 `json:"type"`
	KeySize    uint64 `json:"key_size"`
	ValueSize  uint64 `json:"value_size"`
	MaxEntries uint64 `json:"max_entries"`
	Flags      uint64 `json:"flags"`
	Memlock    uint64 `json:"memlock_bytes"`
}

func ReadProcess(pid int) (ProcessSnapshot, error) {
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return ProcessSnapshot{}, err
	}
	closing := strings.LastIndexByte(string(stat), ')')
	if closing < 0 {
		return ProcessSnapshot{}, errors.New("malformed /proc stat")
	}
	fields := strings.Fields(string(stat[closing+1:]))
	// fields starts at field 3 (state), so utime=14 and stime=15 map to 11 and 12.
	if len(fields) < 13 {
		return ProcessSnapshot{}, errors.New("short /proc stat")
	}
	userTicks, err := strconv.ParseUint(fields[11], 10, 64)
	if err != nil {
		return ProcessSnapshot{}, err
	}
	systemTicks, err := strconv.ParseUint(fields[12], 10, 64)
	if err != nil {
		return ProcessSnapshot{}, err
	}
	minorFaults, err := strconv.ParseUint(fields[7], 10, 64)
	if err != nil {
		return ProcessSnapshot{}, err
	}
	majorFaults, err := strconv.ParseUint(fields[9], 10, 64)
	if err != nil {
		return ProcessSnapshot{}, err
	}
	result := ProcessSnapshot{UserTicks: userTicks, SystemTicks: systemTicks, MinorFaults: minorFaults, MajorFaults: majorFaults}
	result.RunNanoseconds = processCPUNanoseconds(pid)
	// Kernels without CONFIG_TASK_IO_ACCOUNTING omit io or its byte counters.
	// The following mandatory status read still detects a vanished process.
	var readOK, writeOK bool
	if err = readKeyValues(fmt.Sprintf("/proc/%d/io", pid), func(key, value string) {
		switch key {
		case "read_bytes":
			v, e := strconv.ParseUint(value, 10, 64)
			result.ReadBytes, readOK = v, e == nil
		case "write_bytes":
			v, e := strconv.ParseUint(value, 10, 64)
			result.WriteBytes, writeOK = v, e == nil
		}
	}); err != nil && !errors.Is(err, os.ErrPermission) && !errors.Is(err, os.ErrNotExist) {
		return ProcessSnapshot{}, err
	}
	result.IOUnavailable = err != nil || !readOK || !writeOK
	if result.IOUnavailable {
		result.ReadBytes, result.WriteBytes = 0, 0
	}
	if err = readKeyValues(fmt.Sprintf("/proc/%d/status", pid), func(key, value string) {
		switch key {
		case "VmRSS", "VmHWM", "VmSwap":
			parts := strings.Fields(value)
			if len(parts) > 0 {
				kilobytes, parseErr := strconv.ParseUint(parts[0], 10, 64)
				if parseErr == nil {
					switch key {
					case "VmRSS":
						result.RSSBytes = kilobytes * 1024
					case "VmHWM":
						result.HighWaterRSSBytes = kilobytes * 1024
					case "VmSwap":
						result.SwapBytes = kilobytes * 1024
					}
				}
			}
		case "Threads":
			result.Threads, _ = strconv.ParseUint(strings.TrimSpace(value), 10, 64)
		case "voluntary_ctxt_switches":
			result.VoluntarySwitches, _ = strconv.ParseUint(strings.TrimSpace(value), 10, 64)
		case "nonvoluntary_ctxt_switches":
			result.InvoluntarySwitches, _ = strconv.ParseUint(strings.TrimSpace(value), 10, 64)
		}
	}); err != nil {
		return ProcessSnapshot{}, err
	}
	if err = readKeyValues(fmt.Sprintf("/proc/%d/smaps_rollup", pid), func(key, value string) {
		parts := strings.Fields(value)
		if len(parts) == 0 {
			return
		}
		kilobytes, parseErr := strconv.ParseUint(parts[0], 10, 64)
		if parseErr != nil {
			return
		}
		switch key {
		case "Pss":
			result.PSSBytes = kilobytes * 1024
		case "Private_Clean", "Private_Dirty", "Private_Hugetlb":
			result.USSBytes += kilobytes * 1024
		}
	}); err != nil && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, os.ErrPermission) {
		return ProcessSnapshot{}, err
	}
	entries, err := os.ReadDir(fmt.Sprintf("/proc/%d/fd", pid))
	if err == nil {
		result.FileDescriptors = uint64(len(entries))
		seenMapIDs := make(map[uint64]bool)
		for _, entry := range entries {
			target, readErr := os.Readlink(fmt.Sprintf("/proc/%d/fd/%s", pid, entry.Name()))
			if readErr != nil {
				continue
			}
			switch {
			case strings.HasPrefix(target, "socket:["):
				result.SocketFileDescriptors++
			case strings.Contains(target, "bpf-map"):
				mapInfo, infoErr := readBPFMapInfo(fmt.Sprintf("/proc/%d/fdinfo/%s", pid, entry.Name()))
				if infoErr == nil {
					if mapInfo.ID != 0 && seenMapIDs[mapInfo.ID] {
						continue
					}
					seenMapIDs[mapInfo.ID] = true
					result.BPFMaps = append(result.BPFMaps, mapInfo)
					result.BPFMapMemlockBytes += mapInfo.Memlock
				}
			case strings.Contains(target, "bpf-prog"):
				result.BPFProgramDescriptors++
			case strings.Contains(target, "bpf-link"):
				result.BPFLinkDescriptors++
			}
		}
	} else if !errors.Is(err, os.ErrPermission) {
		return ProcessSnapshot{}, err
	}
	return result, nil
}

// /proc/PID/schedstat describes only the thread group leader. Linux's
// MAKE_PROCESS_CPUCLOCK(pid, CPUCLOCK_SCHED) includes every thread, even
// workers that have exited. Zero requests the /proc/PID/stat tick fallback.
func processCPUNanoseconds(pid int) uint64 {
	if pid <= 0 {
		return 0
	}
	clockID := int32((^pid << 3) | 2)
	var ts syscall.Timespec
	_, _, errno := syscall.Syscall(syscall.SYS_CLOCK_GETTIME, uintptr(clockID), uintptr(unsafe.Pointer(&ts)), 0)
	if errno != 0 || ts.Sec < 0 {
		return 0
	}
	return uint64(ts.Nano())
}

func ProcessDelta(before, after ProcessSnapshot) (ProcessSnapshot, error) {
	if before.IOUnavailable != after.IOUnavailable {
		return ProcessSnapshot{}, errors.New("process I/O availability changed")
	}
	useClock := before.RunNanoseconds != 0 && after.RunNanoseconds != 0
	if useClock && after.RunNanoseconds < before.RunNanoseconds {
		return ProcessSnapshot{}, errors.New("process CPU clock moved backwards")
	}
	if after.UserTicks < before.UserTicks || after.SystemTicks < before.SystemTicks || after.ReadBytes < before.ReadBytes || after.WriteBytes < before.WriteBytes || after.MinorFaults < before.MinorFaults || after.MajorFaults < before.MajorFaults || after.VoluntarySwitches < before.VoluntarySwitches || after.InvoluntarySwitches < before.InvoluntarySwitches {
		return ProcessSnapshot{}, errors.New("process counters moved backwards")
	}
	result := ProcessSnapshot{
		UserTicks: after.UserTicks - before.UserTicks, SystemTicks: after.SystemTicks - before.SystemTicks,
		IOUnavailable: after.IOUnavailable, ReadBytes: after.ReadBytes - before.ReadBytes, WriteBytes: after.WriteBytes - before.WriteBytes,
		MinorFaults: after.MinorFaults - before.MinorFaults, MajorFaults: after.MajorFaults - before.MajorFaults,
		VoluntarySwitches: after.VoluntarySwitches - before.VoluntarySwitches, InvoluntarySwitches: after.InvoluntarySwitches - before.InvoluntarySwitches,
		RSSBytes: after.RSSBytes, PSSBytes: after.PSSBytes, USSBytes: after.USSBytes, HighWaterRSSBytes: after.HighWaterRSSBytes,
		SwapBytes: after.SwapBytes, Threads: after.Threads, FileDescriptors: after.FileDescriptors, SocketFileDescriptors: after.SocketFileDescriptors,
		BPFProgramDescriptors: after.BPFProgramDescriptors, BPFLinkDescriptors: after.BPFLinkDescriptors,
		BPFMapMemlockBytes: after.BPFMapMemlockBytes, BPFMaps: after.BPFMaps,
	}
	if useClock {
		result.RunNanoseconds = after.RunNanoseconds - before.RunNanoseconds
	} else {
		ticks := result.UserTicks + result.SystemTicks
		result.RunNanoseconds = ticks * 1_000_000_000 / clockTicksPerSecond()
	}
	return result, nil
}

func readBPFMapInfo(path string) (BPFMapSnapshot, error) {
	var result BPFMapSnapshot
	err := readKeyValues(path, func(key, value string) {
		base := 10
		if strings.HasPrefix(value, "0x") {
			base = 0
		}
		parsed, parseErr := strconv.ParseUint(value, base, 64)
		if parseErr != nil {
			return
		}
		switch key {
		case "map_id":
			result.ID = parsed
		case "map_type":
			result.Type = parsed
		case "key_size":
			result.KeySize = parsed
		case "value_size":
			result.ValueSize = parsed
		case "max_entries":
			result.MaxEntries = parsed
		case "map_flags":
			result.Flags = parsed
		case "memlock":
			result.Memlock = parsed
		}
	})
	return result, err
}

var (
	clockTicksOnce sync.Once
	clockTicks     uint64 = 100
)

// Linux publishes _SC_CLK_TCK as AT_CLKTCK in the process auxiliary vector.
// This avoids cgo/getconf and keeps Android builds self-contained.
func clockTicksPerSecond() uint64 {
	clockTicksOnce.Do(func() {
		content, err := os.ReadFile("/proc/self/auxv")
		if err != nil {
			return
		}
		wordSize := strconv.IntSize / 8
		for offset := 0; offset+2*wordSize <= len(content); offset += 2 * wordSize {
			var key, value uint64
			if wordSize == 8 {
				key = binary.NativeEndian.Uint64(content[offset:])
				value = binary.NativeEndian.Uint64(content[offset+wordSize:])
			} else {
				key = uint64(binary.NativeEndian.Uint32(content[offset:]))
				value = uint64(binary.NativeEndian.Uint32(content[offset+wordSize:]))
			}
			if key == 17 && value > 0 {
				clockTicks = value
				return
			}
		}
	})
	return clockTicks
}

func readKeyValues(path string, consume func(string, string)) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		key, value, found := strings.Cut(scanner.Text(), ":")
		if found {
			consume(key, strings.TrimSpace(value))
		}
	}
	return scanner.Err()
}

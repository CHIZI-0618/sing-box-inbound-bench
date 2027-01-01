//go:build linux || android

package metrics

import (
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/CHIZI-0618/sing-box-inbound-bench/internal/netdev"
)

func TestReadSelfAndSystem(t *testing.T) {
	if snapshot, err := ReadProcess(os.Getpid()); err != nil || snapshot.UserTicks+snapshot.SystemTicks == 0 && snapshot.RSSBytes == 0 {
		t.Fatalf("snapshot=%+v err=%v", snapshot, err)
	}
	if snapshot, err := ReadSystem(); err != nil || len(snapshot.CPUTicks) == 0 || snapshot.SoftIRQs == nil {
		t.Fatalf("snapshot=%+v err=%v", snapshot, err)
	}
}

func TestProcessDeltaRejectsBackwardsCounters(t *testing.T) {
	if _, err := ProcessDelta(ProcessSnapshot{UserTicks: 2}, ProcessSnapshot{UserTicks: 1}); err == nil {
		t.Fatal("accepted backwards counters")
	}
}

func TestReadBPFMapInfo(t *testing.T) {
	path := t.TempDir() + "/fdinfo"
	content := "map_type:\t1\nkey_size:\t4\nvalue_size:\t16\nmax_entries:\t1024\nmap_flags:\t0x1\nmemlock:\t65536\nmap_id:\t42\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := readBPFMapInfo(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.ID != 42 || info.Type != 1 || info.KeySize != 4 || info.ValueSize != 16 || info.MaxEntries != 1024 || info.Flags != 1 || info.Memlock != 65536 {
		t.Fatalf("info=%+v", info)
	}
}

func TestHostDeltaIncludesIdleAndWakeupCounters(t *testing.T) {
	before := HostSnapshot{
		System:     SystemSnapshot{CPUTicks: []uint64{1}, CPUByCore: map[string][]uint64{}, SoftIRQs: map[string]uint64{}},
		Interfaces: map[string]netdev.Stats{}, CPUIdleTime: map[string]uint64{"cpu0/cpuidle/state0": 10},
		CPUIdleUsage:  map[string]uint64{"cpu0/cpuidle/state0": 2},
		WakeupSources: map[string]WakeupSource{"timer": {EventCount: 5, WakeupCount: 3, TotalTime: 7, PreventSuspendTime: 1}},
	}
	after := before
	after.System.CPUTicks = []uint64{2}
	after.CPUIdleTime = map[string]uint64{"cpu0/cpuidle/state0": 25}
	after.CPUIdleUsage = map[string]uint64{"cpu0/cpuidle/state0": 6}
	after.WakeupSources = map[string]WakeupSource{"timer": {EventCount: 9, WakeupCount: 5, TotalTime: 12, PreventSuspendTime: 3}}
	delta, err := HostDelta(before, after)
	if err != nil {
		t.Fatal(err)
	}
	if delta.CPUIdleTime["cpu0/cpuidle/state0"] != 15 || delta.CPUIdleUsage["cpu0/cpuidle/state0"] != 4 {
		t.Fatalf("idle delta=%+v/%+v", delta.CPUIdleTime, delta.CPUIdleUsage)
	}
	if got := delta.WakeupSources["timer"]; got.EventCount != 4 || got.WakeupCount != 2 || got.TotalTime != 5 || got.PreventSuspendTime != 2 {
		t.Fatalf("wakeup delta=%+v", got)
	}
}

func TestProcessIOAvailability(t *testing.T) {
	missing := ProcessSnapshot{IOUnavailable: true}
	if _, err := ProcessDelta(missing, ProcessSnapshot{}); err == nil {
		t.Fatal("accepted a change in I/O availability")
	}
	if d, err := ProcessDelta(missing, missing); err != nil || !d.IOUnavailable {
		t.Fatalf("missing I/O reported as measured: %+v %v", d, err)
	}
	if _, err := ReadProcess(-1); err == nil {
		t.Fatal("accepted absent process")
	}
}

func TestProcessCPUClock(t *testing.T) {
	before := processCPUNanoseconds(os.Getpid())
	if before == 0 {
		t.Skip("process clock unavailable")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	done := make(chan struct{})
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		end := time.Now().Add(40 * time.Millisecond)
		for time.Now().Before(end) {
		}
		close(done)
	}()
	<-done
	after := processCPUNanoseconds(os.Getpid())
	if after <= before || after-before < 1_000_000 {
		t.Fatalf("missing worker CPU time: %d -> %d", before, after)
	}
}

func TestProcessDeltaClockSources(t *testing.T) {
	tick := uint64(1_000_000_000) / clockTicksPerSecond()
	for _, tc := range []struct{ start, end, want uint64 }{{0, 0, tick}, {0, 800, tick}, {700, 0, tick}, {700, 800, 100}, {700, 700, 0}} {
		got, err := ProcessDelta(ProcessSnapshot{RunNanoseconds: tc.start}, ProcessSnapshot{RunNanoseconds: tc.end, UserTicks: 1})
		if err != nil || got.RunNanoseconds != tc.want {
			t.Fatalf("%+v: got %d, %v", tc, got.RunNanoseconds, err)
		}
	}
	if _, err := ProcessDelta(ProcessSnapshot{RunNanoseconds: 800}, ProcessSnapshot{RunNanoseconds: 700}); err == nil {
		t.Fatal("accepted clock regression")
	}
}

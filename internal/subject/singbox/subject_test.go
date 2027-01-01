package singbox

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CHIZI-0618/sing-box-inbound-bench/internal/netdev"
	"github.com/CHIZI-0618/sing-box-inbound-bench/internal/protocol"
	"github.com/CHIZI-0618/sing-box-inbound-bench/internal/runner"
	"github.com/CHIZI-0618/sing-box-inbound-bench/internal/subject"
)

func TestOwnedRunDirectory(t *testing.T) {
	root := t.TempDir()
	if _, err := ownedRunDirectory(root, "../escape"); err == nil {
		t.Fatal("accepted escaping run ID")
	}
	path, err := ownedRunDirectory(root, "run-1")
	if err != nil || path == root {
		t.Fatalf("path=%q err=%v", path, err)
	}
}

//go:embed testdata/tc.json
var tcSample []byte

//go:embed testdata/cgroup.json
var cgroupSample []byte

func TestValidateEBPFDiagnostics(t *testing.T) {
	data := cgroupSample
	valid, message, err := validateEBPFDiagnostics(data, protocol.SubjectConfig{Kind: protocol.SubjectEBPFCgroup, CgroupPath: "/sys/fs/cgroup/bench"})
	if err != nil || !valid || message != "" {
		t.Fatalf("valid=%t message=%q err=%v", valid, message, err)
	}
	valid, _, err = validateEBPFDiagnostics(data, protocol.SubjectConfig{Kind: protocol.SubjectEBPFTC})
	if err != nil || valid {
		t.Fatalf("TC proof unexpectedly valid: valid=%t err=%v", valid, err)
	}
}

type fakeRunner struct {
	runs   [][]string
	starts [][]string
}

func (f *fakeRunner) Run(_ context.Context, name string, arguments ...string) ([]byte, error) {
	f.runs = append(f.runs, append([]string{name}, arguments...))
	if len(arguments) > 0 && arguments[0] == "tools" {
		return []byte(`{"probe":"ok"}`), nil
	}
	if len(arguments) > 0 && arguments[0] == "api" {
		return tcSample, nil
	}
	return nil, nil
}

func (f *fakeRunner) Start(name string, arguments []string, _, _ io.Writer) (Process, error) {
	f.starts = append(f.starts, append([]string{name}, arguments...))
	return &fakeProcess{done: make(chan error, 1)}, nil
}

type fakeProcess struct {
	done   chan error
	closed bool
}

func (*fakeProcess) PID() int { return 1234 }
func (p *fakeProcess) Signal(os.Signal) error {
	if !p.closed {
		p.closed = true
		p.done <- nil
		close(p.done)
	}
	return nil
}
func (p *fakeProcess) Kill() error        { return p.Signal(os.Kill) }
func (p *fakeProcess) Done() <-chan error { return p.done }

func TestManagedEBPFDryRunLifecycle(t *testing.T) {
	binary := t.TempDir() + "/sing-box"
	if err := os.WriteFile(binary, []byte("fake"), 0o700); err != nil {
		t.Fatal(err)
	}
	config := protocol.Config{
		ProtocolVersion: protocol.Version, RunID: "dry-run", Subject: protocol.SubjectConfig{
			Kind: protocol.SubjectEBPFTC, SingBoxBinary: binary, OutboundInterface: "eth0", IncludeUID: []uint32{2000},
			APIListen: "127.0.0.1:19091", APIToken: "secret",
		},
		Execution: protocol.ExecutionConfig{TemporaryDirectory: t.TempDir(), StartupTimeoutMS: 1000},
		Workload:  protocol.WorkloadConfig{Protocol: protocol.ProtocolTCP, Target: "192.0.2.1:9000"},
	}
	commands := &fakeRunner{}
	managed := New(config, commands)
	managed.FindProcesses = func([]string) ([]string, error) { return nil, nil }
	warmupDetails, _ := json.Marshal(map[string]any{
		"identity": protocol.WorkerIdentity{PID: 4321, UID: 2000},
		"workload": protocol.WorkloadResult{SocketPaths: []protocol.SocketPathEvidence{{Network: "tcp", ClientLocal: "192.0.2.1:1000", ServerObservedPeer: "192.0.2.1:2000"}}},
	})
	_, err := runner.Execute(context.Background(), managed,
		func(context.Context) (subject.WarmupEvidence, error) {
			return subject.WarmupEvidence{Valid: true, Details: warmupDetails}, nil
		},
		func(context.Context, protocol.PathProof) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if len(commands.runs) != 4 || len(commands.starts) != 1 {
		t.Fatalf("runs=%v starts=%v", commands.runs, commands.starts)
	}
	if commands.runs[0][1] != "tools" || commands.runs[1][1] != "check" || commands.runs[2][1] != "api" || commands.runs[3][1] != "api" {
		t.Fatalf("runs=%v", commands.runs)
	}
	if got := strings.Join(commands.runs[0], " "); !strings.Contains(got, "--local-data-plane socket_assign ") {
		t.Fatalf("probe=%s", got)
	}
	if got := commands.runs[2]; len(got) < 7 || got[2] != "--url" || got[4] != "--secret" || got[6] != "ebpf" {
		t.Fatalf("api command=%v", got)
	}
}

func TestManagedCreatesAndRemovesOnlyItsWorkerCgroup(t *testing.T) {
	root := t.TempDir()
	cgroupPath := root + "/worker"
	config := protocol.Config{
		RunID:     "cgroup-owner",
		Subject:   protocol.SubjectConfig{Kind: protocol.SubjectEBPFCgroup, CgroupPath: cgroupPath, APIListen: "127.0.0.1:9090"},
		Execution: protocol.ExecutionConfig{TemporaryDirectory: t.TempDir()},
		Workload:  protocol.WorkloadConfig{Protocol: protocol.ProtocolTCP, Target: "192.0.2.1:9000"},
	}
	managed := New(config, &fakeRunner{})
	if err := managed.Snapshot(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := managed.Setup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(cgroupPath); err != nil {
		t.Fatal(err)
	}
	if err := managed.Cleanup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(root); err != nil {
		t.Fatal("cleanup removed the parent cgroup")
	}
	if err := managed.VerifyRestore(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestManagedDirectUDPWaitsForUDPListener(t *testing.T) {
	commands := &fakeRunner{}
	managed := New(protocol.Config{
		Subject:   protocol.SubjectConfig{Kind: protocol.SubjectDirect, Listen: "127.0.0.1:18080"},
		Execution: protocol.ExecutionConfig{StartupTimeoutMS: 1000},
		Workload:  protocol.WorkloadConfig{Protocol: protocol.ProtocolUDP},
	}, commands)
	var network string
	var port uint16
	var ipv6 bool
	managed.HasSocket = func(gotNetwork string, gotPort uint16, gotIPv6 bool) (bool, error) {
		network, port, ipv6 = gotNetwork, gotPort, gotIPv6
		return true, nil
	}
	if err := managed.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if network != "udp" || port != 18080 || ipv6 {
		t.Fatalf("listener probe network=%q port=%d ipv6=%t", network, port, ipv6)
	}
}

func TestManagedTunWaitsForAPIListenerAfterInterface(t *testing.T) {
	commands := &fakeRunner{}
	managed := New(protocol.Config{
		Subject: protocol.SubjectConfig{
			Kind: protocol.SubjectTun, TunName: "sbi0", APIListen: "127.0.0.1:19091",
		},
		Execution: protocol.ExecutionConfig{StartupTimeoutMS: 1000},
	}, commands)
	managed.ReadInterface = func(name string) (netdev.Stats, error) {
		if name != "sbi0" {
			t.Fatalf("interface=%s", name)
		}
		return netdev.Stats{}, nil
	}
	var probes int
	managed.HasSocket = func(network string, port uint16, ipv6 bool) (bool, error) {
		probes++
		if network != "tcp" || port != 19091 || ipv6 {
			t.Fatalf("listener probe network=%q port=%d ipv6=%t", network, port, ipv6)
		}
		return probes == 2, nil
	}
	if err := managed.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if probes != 2 {
		t.Fatalf("probes=%d", probes)
	}
}

func TestManagedTunReportsAPIProbeFailure(t *testing.T) {
	managed := New(protocol.Config{
		Subject:   protocol.SubjectConfig{Kind: protocol.SubjectTun, TunName: "sbi0", APIListen: "127.0.0.1:19091"},
		Execution: protocol.ExecutionConfig{StartupTimeoutMS: 1000},
	}, &fakeRunner{})
	managed.ReadInterface = func(string) (netdev.Stats, error) { return netdev.Stats{}, nil }
	managed.HasSocket = func(string, uint16, bool) (bool, error) { return false, errors.New("probe failed") }
	if err := managed.Start(context.Background()); err == nil || !strings.Contains(err.Error(), "inspect API listener") {
		t.Fatalf("err=%v", err)
	}
}

func TestParseIPTablesAutoRedirectState(t *testing.T) {
	output := []byte(`[0:0] -N sing-box-cont-1
[7:448] -A sing-box-cont-1 -p udp -j NFQUEUE --queue-num 100 --queue-bypass
[3:180] -A sing-box-cont-3 -p tcp -j NFQUEUE --queue-num 100 --queue-bypass
[0:0] -A sing-box-forward -o sbi0 -j ACCEPT
`)
	state, packets, err := parseIPTablesAutoRedirectState(output, "sbi0")
	if err != nil || packets != 10 || !strings.Contains(state, "sing-box-cont-1") || !strings.Contains(state, "sbi0") {
		t.Fatalf("state=%q packets=%d err=%v", state, packets, err)
	}
}

func TestNFTablesQueuePackets(t *testing.T) {
	output := []byte(`{"nftables":[{"rule":{"family":"inet","table":"sing-box","chain":"output_prematch","expr":[{"counter":{"packets":7,"bytes":448}},{"queue":{"num":100}}]}},{"rule":{"expr":[{"counter":{"packets":99,"bytes":1}},{"accept":null}]}}]}`)
	if packets := nftablesQueuePackets(output); packets != 7 {
		t.Fatalf("packets=%d", packets)
	}
}

func TestAutoRedirectRejectsConnectedTarget(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "sing-box")
	if err := os.WriteFile(binary, []byte("fake"), 0o700); err != nil {
		t.Fatal(err)
	}
	managed := New(protocol.Config{
		Subject: protocol.SubjectConfig{
			Kind: protocol.SubjectTunAuto, SingBoxBinary: binary, TunName: "sbi0", OutboundInterface: "wlan0",
		},
		Workload: protocol.WorkloadConfig{Protocol: protocol.ProtocolUDP, Target: "10.212.17.63:19090"},
	}, &fakeRunner{})
	managed.FindProcesses = func([]string) ([]string, error) { return nil, nil }
	managed.ReadInterface = func(string) (netdev.Stats, error) { return netdev.Stats{}, os.ErrNotExist }
	managed.ReadPrefixes = func(string) ([]netip.Prefix, error) {
		return []netip.Prefix{netip.MustParsePrefix("10.212.0.0/19")}, nil
	}
	if err := managed.Preflight(context.Background()); err == nil || !strings.Contains(err.Error(), "connected prefix") {
		t.Fatalf("err=%v", err)
	}
}

func nextSample(data []byte) []byte {
	return bytes.ReplaceAll(data, []byte("1700000000000"), []byte("1700000000001"))
}

func TestRuntimeDiagnosticsContract(t *testing.T) {
	for _, test := range []struct {
		kind protocol.SubjectKind
		data []byte
	}{{protocol.SubjectEBPFTC, tcSample}, {protocol.SubjectEBPFCgroup, cgroupSample}} {
		t.Run(string(test.kind), func(t *testing.T) {
			m := New(protocol.Config{Subject: protocol.SubjectConfig{Kind: test.kind, OutboundInterface: "eth0", CgroupPath: "/sys/fs/cgroup/bench"}}, nil)
			after := nextSample(test.data)
			if err := m.ValidateRuntimeDiagnostics(test.data, after); err != nil {
				t.Fatal(err)
			}
			if err := m.ValidateRuntimeDiagnostics(test.data, test.data); err == nil {
				t.Fatal("accepted stale data")
			}
			reject := func(from, to string) {
				t.Helper()
				mutated := bytes.Replace(after, []byte(from), []byte(to), 1)
				if bytes.Equal(mutated, after) || !json.Valid(mutated) {
					t.Fatalf("invalid mutation %s", from)
				}
				if err := m.ValidateRuntimeDiagnostics(test.data, mutated); err == nil {
					t.Fatalf("accepted %s", to)
				}
			}
			reject(`"schemaVersion": 41`, `"schemaVersion": 40`)
			reject("inbound-1", "inbound-2")
			reject("source-1", "source-2")
			reject(`"available": true`, `"available": false`)
			reject(`"counterSamples"`, `"missingSamples"`)
			reject(`"role": "local"`, `"role": "shared"`)
			reject(`"unrecoverable": false`, `"unrecoverable": true`)
			reject(`"assignmentLookupFailures": "0"`, `"assignmentLookupFailures": 1`)
			reject(`"queueDrops": "0"`, `"queueDrops": "1"`)
			reject(`"queueDrops"`, `"unknownDrops"`)
			reject(`"tcSKAssignFailures": "0"`, `"tcSKAssignFailures": null`)
			if test.kind == protocol.SubjectEBPFCgroup {
				reject(`"cgroupRingbufDropsKnown": true`, `"cgroupRingbufDropsKnown": false`)
				reject(`"cgroupQueueOverflows": "0"`, `"cgroupQueueOverflows": "1"`)
			}
			higher := bytes.Replace(test.data, []byte(`"queueDrops": "0"`), []byte(`"queueDrops": "1"`), 1)
			if err := m.ValidateRuntimeDiagnostics(higher, after); err == nil {
				t.Fatal("accepted counter reset")
			}
		})
	}
}

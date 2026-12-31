// This test runs inside sing-box/daemon via a Go overlay. Keep the benchmark
// binary independent of the producer and its optional transport dependencies.
package daemon

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"google.golang.org/protobuf/encoding/protojson"
)

func TestBenchmarkContract(t *testing.T) {
	now := time.UnixMilli(1700000000000)
	for _, path := range []struct{ plane, source, mechanism, name string }{
		{"socket_assign", "tc", "tcx", "eth0"},
		{"cgroup", "cgroup", "cgroup", "/sys/fs/cgroup/bench"},
	} {
		d := adapter.EBPFRuntimeDiagnostics{
			InstanceID: "inbound-1", ObservedAt: now, Tag: "benchmark-ebpf-in", State: "normal",
			Local:          adapter.EBPFPathDiagnostics{Enabled: true, DataPlane: path.plane},
			Attachments:    []adapter.EBPFAttachmentDiagnostics{{InterfaceName: path.name, Role: "local", Mechanism: path.mechanism}},
			CounterSamples: []adapter.EBPFCounterSample{{Source: path.source, Available: true, ObservedAt: now, InstanceID: "source-1"}},
		}
		if path.source == "cgroup" {
			d.UDP.ReleaseObserver = true
			d.Recovery.CgroupRingbufDropsKnown = true
		}
		response := &EBPFDiagnosticsResponse{SchemaVersion: adapter.EBPFDiagnosticsSchemaVersion, Inbounds: []*EBPFInboundDiagnostics{marshalEBPFDiagnostics(d)}}
		data, err := (protojson.MarshalOptions{UseProtoNames: true, EmitUnpopulated: true}).Marshal(response)
		if err != nil {
			t.Fatal(err)
		}
		// Protobuf deliberately varies insignificant whitespace.
		var canonical json.RawMessage
		if err = json.Unmarshal(data, &canonical); err != nil {
			t.Fatal(err)
		}
		data, err = json.MarshalIndent(canonical, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(os.Getenv("CONTRACT_OUTPUT"), path.source+".json"), append(data, '\n'), 0644); err != nil {
			t.Fatal(err)
		}
	}
}

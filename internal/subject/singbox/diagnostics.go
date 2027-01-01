package singbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"

	"github.com/CHIZI-0618/sing-box-inbound-bench/internal/protocol"
)

type protoUint64 uint64

func (v *protoUint64) UnmarshalJSON(content []byte) error {
	content = bytes.TrimSpace(content)
	if len(content) == 0 {
		return errors.New("empty protobuf integer")
	}
	if content[0] == '"' {
		var value string
		if err := json.Unmarshal(content, &value); err != nil {
			return err
		}
		parsed, err := strconv.ParseUint(value, 10, 64)
		*v = protoUint64(parsed)
		return err
	}
	parsed, err := strconv.ParseUint(string(content), 10, 64)
	*v = protoUint64(parsed)
	return err
}

type diagnosticsEnvelope struct {
	SchemaVersion int
	Inbounds      []ebpfInboundDiagnostics
}

type counterSample struct {
	Source, InstanceID, Error string
	Available                 bool
	ObservedAt                protoUint64
}

type ebpfInboundDiagnostics struct {
	Tag, State, InstanceID string
	ObservedAt             protoUint64
	Local                  struct {
		Enabled   bool
		DataPlane string
	}
	Attachments    []struct{ InterfaceName, Role, Mechanism string }
	CounterSamples []counterSample
	Counters       map[string]protoUint64
	UDP            struct {
		ReleaseObserver *bool
		NAT             map[string]protoUint64
	}
	Recovery struct {
		LastError                                                                                                    *string
		Pending, Unrecoverable, CgroupRingbufDropsKnown                                                              *bool
		CgroupRingbufDrops, CgroupQueueOverflows, CgroupDeadlineOverflows, CgroupReaderFailures, CgroupSweepFailures *protoUint64
	}
}

func (m *Managed) ObserveRuntimeDiagnostics(ctx context.Context) (json.RawMessage, error) {
	observation, _, err := m.observeEBPFOnce(ctx)
	return observation.Data, err
}

func decodeBenchmarkInbound(data []byte) (ebpfInboundDiagnostics, error) {
	var d diagnosticsEnvelope
	if err := json.Unmarshal(data, &d); err != nil {
		return ebpfInboundDiagnostics{}, err
	}
	if d.SchemaVersion != 41 {
		return ebpfInboundDiagnostics{}, fmt.Errorf("unsupported eBPF schema %d", d.SchemaVersion)
	}
	var match *ebpfInboundDiagnostics
	for i := range d.Inbounds {
		if d.Inbounds[i].Tag != "benchmark-ebpf-in" {
			continue
		}
		if match != nil {
			return ebpfInboundDiagnostics{}, errors.New("ambiguous benchmark eBPF inbound")
		}
		match = &d.Inbounds[i]
	}
	if match == nil {
		return ebpfInboundDiagnostics{}, errors.New("benchmark eBPF inbound missing from diagnostics")
	}
	return *match, nil
}

func validateEBPFDiagnostics(data []byte, config protocol.SubjectConfig) (bool, string, error) {
	d, err := decodeBenchmarkInbound(data)
	if err != nil {
		return false, "", err
	}
	if err = d.validatePath(config); err != nil {
		return false, err.Error(), nil
	}
	return true, "", nil
}

func (d *ebpfInboundDiagnostics) validatePath(config protocol.SubjectConfig) error {
	plane := ebpfDataPlane(config.Kind)
	if d.State != "normal" || !d.Local.Enabled || d.Local.DataPlane != plane {
		return fmt.Errorf("runtime state=%s local=%t plane=%s", d.State, d.Local.Enabled, d.Local.DataPlane)
	}
	for _, a := range d.Attachments {
		if a.Role != "local" || a.InterfaceName == "" {
			continue
		}
		if plane == "cgroup" {
			if a.Mechanism == "cgroup" && filepath.Clean(a.InterfaceName) == filepath.Clean(config.CgroupPath) {
				return nil
			}
		} else if (a.Mechanism == "tcx" || a.Mechanism == "clsact") && (config.OutboundInterface == "" || config.OutboundInterface == a.InterfaceName) {
			return nil
		}
	}
	return errors.New("no matching local attachment")
}

// Only compare counters backed by the same live producer. A fresh inbound
// or replacement map may have the same tag and even the same numeric values.
func (d *ebpfInboundDiagnostics) samples() (map[string]counterSample, error) {
	if d.InstanceID == "" || d.ObservedAt == 0 {
		return nil, errors.New("missing inbound identity or timestamp")
	}
	samples := make(map[string]counterSample)
	for _, s := range d.CounterSamples {
		if s.Source == "" || s.InstanceID == "" || !s.Available || s.ObservedAt == 0 || s.Error != "" {
			return nil, fmt.Errorf("unavailable eBPF sample %q: %s", s.Source, s.Error)
		}
		if _, ok := samples[s.Source]; ok {
			return nil, fmt.Errorf("duplicate eBPF sample %q", s.Source)
		}
		samples[s.Source] = s
	}
	required := "tc"
	if d.Local.DataPlane == "cgroup" {
		required = "cgroup"
	}
	if _, ok := samples[required]; !ok {
		return nil, fmt.Errorf("missing %s sample", required)
	}
	return samples, nil
}

// The CLI emits even zero-valued protobuf scalars. Missing values indicate
// an incompatible or incomplete observation, never a measured zero.
func (d *ebpfInboundDiagnostics) failures() (map[string]protoUint64, error) {
	r := d.Recovery
	if r.Pending == nil || r.Unrecoverable == nil || r.LastError == nil || d.UDP.ReleaseObserver == nil {
		return nil, errors.New("incomplete recovery or UDP status")
	}
	if *r.Pending || *r.Unrecoverable {
		return nil, errors.New("eBPF recovery pending or unrecoverable")
	}
	result := make(map[string]protoUint64)
	for _, group := range []struct {
		prefix string
		values map[string]protoUint64
		keys   []string
	}{
		{"counters.", d.Counters, []string{
			"assignmentLookupFailures", "tcSocketLookupFailures", "tcSKAssignFailures", "tcAssignmentUpdateFailures",
			"tokenReservationFailures", "rewriteFailures", "sharedReconcileFailures", "recoveryAttempts", "recoveryFailures",
			"fakeIPICMPRewriteFailureDrops", "tcReturnUpdateFailures", "tcReturnConflicts",
			"tcReturnFlowMissing", "tcReturnGenerationMismatch", "tcReturnFragmentMissing", "tcReturnFragmentExpired",
			"processOwnerUpdateFailures", "processMetadataUpdateFailures",
		}},
		{"udp.nat.", d.UDP.NAT, []string{
			"capacityEvictions", "queueDrops", "pendingReleaseCapacityRejected", "redirectAdmissionFailures",
			"udpTokenAdmissionFailures", "udpTokenReverseFailures", "udpPeerAdmissionFailures", "tcpPeerAdmissionFailures",
			"udpRecoveryAdmissionFailures", "sendBusyDrops", "sendTooLargeDrops", "replyRejectedDrops",
		}},
	} {
		for _, name := range group.keys {
			value, ok := group.values[name]
			if !ok {
				return nil, fmt.Errorf("missing %s%s", group.prefix, name)
			}
			result[group.prefix+name] = value
		}
	}
	if d.Local.DataPlane == "cgroup" {
		for key, value := range map[string]*protoUint64{"cgroupQueueOverflows": r.CgroupQueueOverflows, "cgroupDeadlineOverflows": r.CgroupDeadlineOverflows, "cgroupReaderFailures": r.CgroupReaderFailures, "cgroupSweepFailures": r.CgroupSweepFailures} {
			if value == nil {
				return nil, fmt.Errorf("missing recovery.%s", key)
			}
			result["recovery."+key] = *value
		}
		if *d.UDP.ReleaseObserver {
			if r.CgroupRingbufDropsKnown == nil || !*r.CgroupRingbufDropsKnown || r.CgroupRingbufDrops == nil {
				return nil, errors.New("unavailable cgroup ring buffer loss sample")
			}
			result["recovery.cgroupRingbufDrops"] = *r.CgroupRingbufDrops
		}
	}
	return result, nil
}

func (m *Managed) ValidateRuntimeDiagnostics(beforeData, afterData json.RawMessage) error {
	var before ebpfInboundDiagnostics
	var samples map[string]counterSample
	var counters map[string]protoUint64
	for index, data := range []json.RawMessage{beforeData, afterData} {
		d, err := decodeBenchmarkInbound(data)
		if err != nil {
			return err
		}
		if err = d.validatePath(m.Config.Subject); err != nil {
			return err
		}
		current, err := d.samples()
		if err != nil {
			return err
		}
		failures, err := d.failures()
		if err != nil {
			return err
		}
		if index == 0 {
			before, samples, counters = d, current, failures
			continue
		}
		if d.InstanceID != before.InstanceID || d.ObservedAt <= before.ObservedAt || len(samples) != len(current) || *d.UDP.ReleaseObserver != *before.UDP.ReleaseObserver {
			return errors.New("eBPF instance, sampling time or source set changed unexpectedly")
		}
		for name, s := range samples {
			next := current[name]
			if next.InstanceID != s.InstanceID || next.ObservedAt <= s.ObservedAt {
				return fmt.Errorf("stale or replaced eBPF source %s", name)
			}
		}
		if *d.Recovery.LastError != "" && *d.Recovery.LastError != *before.Recovery.LastError {
			return fmt.Errorf("eBPF runtime reported a new error: %s", *d.Recovery.LastError)
		}
		var changed []error
		for name, value := range counters {
			if next := failures[name]; next != value {
				changed = append(changed, fmt.Errorf("%s changed (%d -> %d)", name, value, next))
			}
		}
		return errors.Join(changed...)
	}
	return nil
}

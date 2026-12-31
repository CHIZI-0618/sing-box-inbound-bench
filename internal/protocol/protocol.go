package protocol

import (
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

const Version = "inbound-bench/v3"

type SubjectKind string

const (
	SubjectRaw        SubjectKind = "raw"
	SubjectDirect     SubjectKind = "direct"
	SubjectEBPFTC     SubjectKind = "ebpf-tc"
	SubjectEBPFCgroup SubjectKind = "ebpf-cgroup"
	SubjectRedirect   SubjectKind = "redirect"
	SubjectTProxy     SubjectKind = "tproxy"
	SubjectTun        SubjectKind = "tun"
	SubjectTunAuto    SubjectKind = "tun-auto-redirect"
)

var subjectKinds = []SubjectKind{SubjectRaw, SubjectDirect, SubjectRedirect, SubjectTProxy, SubjectTun, SubjectTunAuto, SubjectEBPFTC, SubjectEBPFCgroup}

type WorkloadProtocol string

const (
	ProtocolTCP WorkloadProtocol = "tcp"
	ProtocolUDP WorkloadProtocol = "udp"
)

type WorkloadMode string

type UDPSocketMode string

const (
	ModeEcho             WorkloadMode  = "echo"
	ModeBulkUpload       WorkloadMode  = "bulk-upload"
	ModeBulkDownload     WorkloadMode  = "bulk-download"
	ModeShort            WorkloadMode  = "short"
	ModeIdle             WorkloadMode  = "idle"
	ModePPS              WorkloadMode  = "pps"
	ModeStandby          WorkloadMode  = "standby"
	UDPSocketConnected   UDPSocketMode = "connected"
	UDPSocketUnconnected UDPSocketMode = "unconnected"
)

type Config struct {
	ProtocolVersion string          `json:"protocol_version"`
	RunID           string          `json:"run_id"`
	Subject         SubjectConfig   `json:"subject"`
	Workload        WorkloadConfig  `json:"workload"`
	Execution       ExecutionConfig `json:"execution"`
}

type SubjectConfig struct {
	Kind              SubjectKind `json:"kind"`
	SingBoxBinary     string      `json:"sing_box_binary,omitempty"`
	Listen            string      `json:"listen,omitempty"`
	Target            string      `json:"target,omitempty"`
	OutboundInterface string      `json:"outbound_interface,omitempty"`
	CgroupPath        string      `json:"cgroup_path,omitempty"`
	IncludeUID        []uint32    `json:"include_uid,omitempty"`
	APIListen         string      `json:"api_listen,omitempty"`
	APIToken          string      `json:"api_token,omitempty"`
	ExtraArguments    []string    `json:"extra_arguments,omitempty"`
	TunName           string      `json:"tun_name,omitempty"`
	TunAddress        []string    `json:"tun_address,omitempty"`
	MTU               uint32      `json:"mtu,omitempty"`
	FirewallBinary    string      `json:"firewall_binary,omitempty"`
	IPBinary          string      `json:"ip_binary,omitempty"`
	Mark              uint32      `json:"mark,omitempty"`
	RouteTable        int         `json:"route_table,omitempty"`
	RulePriority      int         `json:"rule_priority,omitempty"`
}

type WorkloadConfig struct {
	Protocol      WorkloadProtocol `json:"protocol"`
	Mode          WorkloadMode     `json:"mode"`
	Target        string           `json:"target"`
	PayloadBytes  int              `json:"payload_bytes"`
	Requests      int              `json:"requests,omitempty"`
	DurationMS    int64            `json:"duration_ms,omitempty"`
	Connections   int              `json:"connections,omitempty"`
	Flows         int              `json:"flows,omitempty"`
	OfferedPPS    int              `json:"offered_pps,omitempty"`
	UDPSocketMode UDPSocketMode    `json:"udp_socket_mode,omitempty"`
	TimeoutMS     int64            `json:"timeout_ms,omitempty"`
}

type ExecutionConfig struct {
	WarmupRepetitions  int     `json:"warmup_repetitions"`
	Repetitions        int     `json:"repetitions"`
	OutputDirectory    string  `json:"output_directory"`
	TemporaryDirectory string  `json:"temporary_directory,omitempty"`
	StartupTimeoutMS   int64   `json:"startup_timeout_ms,omitempty"`
	WorkerUID          *uint32 `json:"worker_uid,omitempty"`
}

type Manifest struct {
	ProtocolVersion string            `json:"protocol_version"`
	RunID           string            `json:"run_id"`
	CreatedAt       time.Time         `json:"created_at"`
	ToolVersion     string            `json:"tool_version"`
	GoVersion       string            `json:"go_version"`
	GOOS            string            `json:"goos"`
	GOARCH          string            `json:"goarch"`
	Hostname        string            `json:"hostname,omitempty"`
	Subject         SubjectKind       `json:"subject"`
	Topology        string            `json:"topology,omitempty"`
	Properties      map[string]string `json:"properties,omitempty"`
}

type PathProof struct {
	Valid      bool            `json:"valid"`
	Method     string          `json:"method"`
	ObservedAt time.Time       `json:"observed_at"`
	Before     json.RawMessage `json:"before,omitempty"`
	After      json.RawMessage `json:"after,omitempty"`
	Evidence   json.RawMessage `json:"evidence,omitempty"`
	Error      string          `json:"error,omitempty"`
}

type Validity struct {
	Valid   bool     `json:"valid"`
	Reasons []string `json:"reasons,omitempty"`
}

type PhaseResult struct {
	Name       string    `json:"name"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
	Success    bool      `json:"success"`
	Error      string    `json:"error,omitempty"`
}

type ExecutionTrace struct {
	StartedAt       time.Time     `json:"started_at"`
	FinishedAt      time.Time     `json:"finished_at"`
	RestoreVerified bool          `json:"restore_verified"`
	Phases          []PhaseResult `json:"phases"`
}

type ArtifactRecord struct {
	Name      string `json:"name"`
	SHA256    string `json:"sha256"`
	Size      int64  `json:"size"`
	Truncated bool   `json:"truncated,omitempty"`
}

type Counters struct {
	Operations      uint64 `json:"operations"`
	Failed          uint64 `json:"failed"`
	BytesSent       uint64 `json:"bytes_sent"`
	BytesReceived   uint64 `json:"bytes_received"`
	PacketsSent     uint64 `json:"packets_sent,omitempty"`
	PacketsReceived uint64 `json:"packets_received,omitempty"`
	Lost            uint64 `json:"lost,omitempty"`
	Reordered       uint64 `json:"reordered,omitempty"`
	Corrupt         uint64 `json:"corrupt,omitempty"`
}

type SocketPathEvidence struct {
	Network            string `json:"network"`
	ClientLocal        string `json:"client_local"`
	ServerObservedPeer string `json:"server_observed_peer"`
}

type WorkerIdentity struct {
	PID            int    `json:"pid"`
	UID            uint32 `json:"uid"`
	CgroupPath     string `json:"cgroup_path,omitempty"`
	CgroupVerified bool   `json:"cgroup_verified"`
}

type WorkloadTiming struct {
	StartedAt        time.Time `json:"started_at"`
	SetupDurationNS  int64     `json:"setup_duration_ns"`
	ActiveDurationNS int64     `json:"active_duration_ns"`
	DrainDurationNS  int64     `json:"drain_duration_ns"`
	FinishedAt       time.Time `json:"finished_at"`
}

type WorkloadResult struct {
	Counters             Counters             `json:"counters"`
	LatencyNS            []int64              `json:"latency_ns,omitempty"`
	ConnectLatencyNS     []int64              `json:"connect_latency_ns,omitempty"`
	ApplicationLatencyNS []int64              `json:"application_latency_ns,omitempty"`
	SocketPaths          []SocketPathEvidence `json:"socket_paths,omitempty"`
	Timing               WorkloadTiming       `json:"timing"`
}

type ResourceDelta struct {
	WallNanoseconds              int64                           `json:"wall_nanoseconds"`
	ClientUserTicks              uint64                          `json:"client_user_ticks,omitempty"`
	ClientSystemTicks            uint64                          `json:"client_system_ticks,omitempty"`
	ClientRunNanoseconds         uint64                          `json:"client_run_nanoseconds,omitempty"`
	ClientIOUnavailable          bool                            `json:"client_io_unavailable,omitempty"`
	ClientReadBytes              uint64                          `json:"client_read_bytes,omitempty"`
	ClientWriteBytes             uint64                          `json:"client_write_bytes,omitempty"`
	ClientRSSBytes               uint64                          `json:"client_rss_bytes,omitempty"`
	ClientPSSBytes               uint64                          `json:"client_pss_bytes,omitempty"`
	ClientUSSBytes               uint64                          `json:"client_uss_bytes,omitempty"`
	ClientHighWaterRSSBytes      uint64                          `json:"client_high_water_rss_bytes,omitempty"`
	ClientSwapBytes              uint64                          `json:"client_swap_bytes,omitempty"`
	ClientMinorFaults            uint64                          `json:"client_minor_faults,omitempty"`
	ClientMajorFaults            uint64                          `json:"client_major_faults,omitempty"`
	ClientVoluntarySwitches      uint64                          `json:"client_voluntary_switches,omitempty"`
	ClientInvoluntarySwitches    uint64                          `json:"client_involuntary_switches,omitempty"`
	ClientThreads                uint64                          `json:"client_threads,omitempty"`
	ClientFileDescriptors        uint64                          `json:"client_file_descriptors,omitempty"`
	ClientSocketDescriptors      uint64                          `json:"client_socket_descriptors,omitempty"`
	SubjectUserTicks             uint64                          `json:"subject_user_ticks,omitempty"`
	SubjectSystemTicks           uint64                          `json:"subject_system_ticks,omitempty"`
	SubjectRunNanoseconds        uint64                          `json:"subject_run_nanoseconds,omitempty"`
	SubjectIOUnavailable         bool                            `json:"subject_io_unavailable,omitempty"`
	SubjectReadBytes             uint64                          `json:"subject_read_bytes,omitempty"`
	SubjectWriteBytes            uint64                          `json:"subject_write_bytes,omitempty"`
	SubjectRSSBytes              uint64                          `json:"subject_rss_bytes,omitempty"`
	SubjectPSSBytes              uint64                          `json:"subject_pss_bytes,omitempty"`
	SubjectUSSBytes              uint64                          `json:"subject_uss_bytes,omitempty"`
	SubjectHighWaterRSSBytes     uint64                          `json:"subject_high_water_rss_bytes,omitempty"`
	SubjectSwapBytes             uint64                          `json:"subject_swap_bytes,omitempty"`
	SubjectMinorFaults           uint64                          `json:"subject_minor_faults,omitempty"`
	SubjectMajorFaults           uint64                          `json:"subject_major_faults,omitempty"`
	SubjectVoluntarySwitches     uint64                          `json:"subject_voluntary_switches,omitempty"`
	SubjectInvoluntarySwitches   uint64                          `json:"subject_involuntary_switches,omitempty"`
	SubjectThreads               uint64                          `json:"subject_threads,omitempty"`
	SubjectFileDescriptors       uint64                          `json:"subject_file_descriptors,omitempty"`
	SubjectSocketDescriptors     uint64                          `json:"subject_socket_descriptors,omitempty"`
	SubjectBPFProgramDescriptors uint64                          `json:"subject_bpf_program_descriptors,omitempty"`
	SubjectBPFLinkDescriptors    uint64                          `json:"subject_bpf_link_descriptors,omitempty"`
	SubjectBPFMapMemlockBytes    uint64                          `json:"subject_bpf_map_memlock_bytes,omitempty"`
	SubjectBPFMaps               []BPFMapCounters                `json:"subject_bpf_maps,omitempty"`
	SystemCPUTicks               []uint64                        `json:"system_cpu_ticks,omitempty"`
	SystemCPUByCore              map[string][]uint64             `json:"system_cpu_by_core,omitempty"`
	SystemSoftIRQs               map[string]uint64               `json:"system_softirqs,omitempty"`
	SystemTCP                    map[string]uint64               `json:"system_tcp,omitempty"`
	SystemContextSwitches        uint64                          `json:"system_context_switches,omitempty"`
	SystemProcessesCreated       uint64                          `json:"system_processes_created,omitempty"`
	SystemPageFaults             uint64                          `json:"system_page_faults,omitempty"`
	SystemMajorPageFaults        uint64                          `json:"system_major_page_faults,omitempty"`
	SystemMigrations             uint64                          `json:"system_migrations,omitempty"`
	Interfaces                   map[string]InterfaceCounters    `json:"interfaces,omitempty"`
	ThermalBefore                map[string]int64                `json:"thermal_before_millicelsius,omitempty"`
	ThermalAfter                 map[string]int64                `json:"thermal_after_millicelsius,omitempty"`
	CPUFrequencyBefore           map[string]int64                `json:"cpu_frequency_before_khz,omitempty"`
	CPUFrequencyAfter            map[string]int64                `json:"cpu_frequency_after_khz,omitempty"`
	CPUIdleTime                  map[string]uint64               `json:"cpu_idle_time_microseconds,omitempty"`
	CPUIdleUsage                 map[string]uint64               `json:"cpu_idle_usage,omitempty"`
	WakeupSources                map[string]WakeupSourceCounters `json:"wakeup_sources,omitempty"`
	ConntrackCountBefore         *uint64                         `json:"conntrack_count_before,omitempty"`
	ConntrackCountAfter          *uint64                         `json:"conntrack_count_after,omitempty"`
}

type WakeupSourceCounters struct {
	EventCount         uint64 `json:"event_count"`
	WakeupCount        uint64 `json:"wakeup_count"`
	TotalTime          uint64 `json:"total_time"`
	PreventSuspendTime uint64 `json:"prevent_suspend_time"`
}

type BPFMapCounters struct {
	ID         uint64 `json:"id"`
	Type       uint64 `json:"type"`
	KeySize    uint64 `json:"key_size"`
	ValueSize  uint64 `json:"value_size"`
	MaxEntries uint64 `json:"max_entries"`
	Flags      uint64 `json:"flags"`
	Memlock    uint64 `json:"memlock_bytes"`
}

type InterfaceCounters struct {
	RXBytes   uint64 `json:"rx_bytes"`
	RXPackets uint64 `json:"rx_packets"`
	RXErrors  uint64 `json:"rx_errors"`
	RXDropped uint64 `json:"rx_dropped"`
	TXBytes   uint64 `json:"tx_bytes"`
	TXPackets uint64 `json:"tx_packets"`
	TXErrors  uint64 `json:"tx_errors"`
	TXDropped uint64 `json:"tx_dropped"`
}

type Repetition struct {
	ProtocolVersion      string              `json:"protocol_version"`
	RunID                string              `json:"run_id"`
	Subject              SubjectKind         `json:"subject"`
	Index                int                 `json:"index"`
	Warmup               bool                `json:"warmup"`
	StartedAt            time.Time           `json:"started_at"`
	DurationNS           int64               `json:"duration_ns"`
	Counters             Counters            `json:"counters"`
	LatencyNS            []int64             `json:"latency_ns,omitempty"`
	ConnectLatencyNS     []int64             `json:"connect_latency_ns,omitempty"`
	ApplicationLatencyNS []int64             `json:"application_latency_ns,omitempty"`
	Worker               *WorkerIdentity     `json:"worker,omitempty"`
	WorkloadTiming       *WorkloadTiming     `json:"workload_timing,omitempty"`
	Resources            ResourceDelta       `json:"resources"`
	Runtime              *RuntimeDiagnostics `json:"runtime_diagnostics,omitempty"`
	PathProof            PathProof           `json:"path_proof"`
	Validity             Validity            `json:"validity"`
	Execution            ExecutionTrace      `json:"execution"`
	Artifacts            []ArtifactRecord    `json:"artifacts,omitempty"`
	Metadata             json.RawMessage     `json:"metadata,omitempty"`
}

type RuntimeDiagnostics struct {
	Before json.RawMessage `json:"before"`
	After  json.RawMessage `json:"after"`
}

var runIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func (c *Config) ApplyDefaults() {
	if c.ProtocolVersion == "" {
		c.ProtocolVersion = Version
	}
	if c.Workload.PayloadBytes == 0 {
		c.Workload.PayloadBytes = 64
	}
	if c.Workload.Connections == 0 {
		c.Workload.Connections = 1
	}
	if c.Workload.Flows == 0 {
		c.Workload.Flows = 1
	}
	if c.Workload.TimeoutMS == 0 {
		c.Workload.TimeoutMS = 2_000
	}
	if c.Workload.Protocol == ProtocolUDP && c.Workload.UDPSocketMode == "" {
		c.Workload.UDPSocketMode = UDPSocketConnected
	}
	if c.Execution.Repetitions == 0 {
		c.Execution.Repetitions = 5
	}
	if c.Execution.StartupTimeoutMS == 0 {
		c.Execution.StartupTimeoutMS = 10_000
	}
	if c.Subject.Kind == SubjectTun || c.Subject.Kind == SubjectTunAuto {
		if c.Subject.TunName == "" {
			c.Subject.TunName = fmt.Sprintf("sbi%08x", crc32.ChecksumIEEE([]byte(c.RunID)))
		}
		if c.Subject.MTU == 0 {
			c.Subject.MTU = 1500
		}
	}
	if c.Subject.Kind == SubjectTProxy {
		if c.Subject.Mark == 0 {
			c.Subject.Mark = 0x00800000
		}
		if c.Subject.RouteTable == 0 {
			c.Subject.RouteTable = 20230
		}
		if c.Subject.RulePriority == 0 {
			c.Subject.RulePriority = 12000
		}
	}
}

func (c Config) Validate() error {
	var errs []error
	if c.ProtocolVersion != Version {
		errs = append(errs, fmt.Errorf("protocol_version must be %q", Version))
	}
	if !runIDPattern.MatchString(c.RunID) {
		errs = append(errs, errors.New("run_id must match [A-Za-z0-9][A-Za-z0-9._-]{0,63}"))
	}
	if !slices.Contains(subjectKinds, c.Subject.Kind) {
		errs = append(errs, fmt.Errorf("unsupported subject %q", c.Subject.Kind))
	}
	if c.Workload.Protocol != ProtocolTCP && c.Workload.Protocol != ProtocolUDP {
		errs = append(errs, fmt.Errorf("unsupported workload protocol %q", c.Workload.Protocol))
	}
	if err := validateMode(c.Workload.Protocol, c.Workload.Mode); err != nil {
		errs = append(errs, err)
	}
	if host, _, err := net.SplitHostPort(c.Workload.Target); err != nil {
		errs = append(errs, fmt.Errorf("workload.target: %w", err))
	} else if net.ParseIP(host) == nil {
		errs = append(errs, errors.New("workload.target must use an IP literal"))
	}
	if c.Workload.PayloadBytes < 1 || c.Workload.PayloadBytes > 1<<20 {
		errs = append(errs, errors.New("payload_bytes must be between 1 and 1048576"))
	}
	if c.Workload.Protocol == ProtocolUDP && c.Workload.PayloadBytes+40 > 65_507 {
		errs = append(errs, errors.New("UDP payload plus 40-byte benchmark header exceeds 65507 bytes"))
	}
	if c.Workload.Protocol == ProtocolUDP {
		if c.Workload.UDPSocketMode != "" && c.Workload.UDPSocketMode != UDPSocketConnected && c.Workload.UDPSocketMode != UDPSocketUnconnected {
			errs = append(errs, fmt.Errorf("unsupported UDP socket mode %q", c.Workload.UDPSocketMode))
		}
	} else if c.Workload.UDPSocketMode != "" {
		errs = append(errs, errors.New("udp_socket_mode is only valid for UDP workloads"))
	}
	if c.Workload.Requests < 0 || c.Workload.DurationMS < 0 || c.Workload.OfferedPPS < 0 {
		errs = append(errs, errors.New("requests, duration_ms and offered_pps cannot be negative"))
	}
	if (c.Workload.Requests == 0) == (c.Workload.DurationMS == 0) {
		errs = append(errs, errors.New("exactly one of workload.requests or workload.duration_ms is required"))
	}
	if c.Workload.Mode == ModePPS {
		if c.Workload.OfferedPPS < 1 || c.Workload.OfferedPPS > 1_000_000_000 {
			errs = append(errs, errors.New("workload.offered_pps must be between 1 and 1000000000 for UDP PPS mode"))
		}
		packetCount := uint64(max(c.Workload.Requests, 0))
		if packetCount == 0 && c.Workload.DurationMS > 0 && c.Workload.OfferedPPS > 0 {
			seconds := uint64(c.Workload.DurationMS / 1_000)
			rate := uint64(c.Workload.OfferedPPS)
			if seconds > ^uint64(0)/rate {
				packetCount = ^uint64(0)
			} else {
				packetCount = seconds*rate + uint64(c.Workload.DurationMS%1_000)*rate/1_000
			}
		}
		if c.Workload.Flows > 0 && packetCount < uint64(c.Workload.Flows) {
			errs = append(errs, fmt.Errorf("UDP PPS workload has %d packets for %d flows", packetCount, c.Workload.Flows))
		}
	} else if c.Workload.OfferedPPS != 0 {
		errs = append(errs, errors.New("workload.offered_pps is only valid for UDP PPS mode"))
	}
	if c.Workload.Connections < 1 || c.Workload.Flows < 1 {
		errs = append(errs, errors.New("connections and flows must be positive"))
	}
	if c.Execution.Repetitions < 1 || c.Execution.WarmupRepetitions < 0 {
		errs = append(errs, errors.New("repetitions must be positive and warmup_repetitions cannot be negative"))
	}
	if c.Execution.OutputDirectory == "" {
		errs = append(errs, errors.New("execution.output_directory is required"))
	}
	if c.Subject.Kind != SubjectRaw && c.Subject.SingBoxBinary == "" {
		errs = append(errs, errors.New("subject.sing_box_binary is required for non-raw subjects"))
	}
	if c.Subject.Kind == SubjectRedirect || c.Subject.Kind == SubjectTProxy {
		if c.Execution.WorkerUID == nil {
			errs = append(errs, errors.New("execution.worker_uid is required for redirect and tproxy isolation"))
		}
		if _, _, err := net.SplitHostPort(c.Subject.Listen); err != nil {
			errs = append(errs, fmt.Errorf("subject.listen: %w", err))
		} else if !hostIsLoopback(c.Subject.Listen) {
			errs = append(errs, errors.New("subject.listen must use a loopback IP for redirect and tproxy"))
		} else if target, targetErr := netip.ParseAddrPort(c.Workload.Target); targetErr == nil {
			listen, _ := netip.ParseAddrPort(c.Subject.Listen)
			if listen.Addr().Is4() != target.Addr().Is4() {
				errs = append(errs, errors.New("subject.listen and workload.target must use the same address family"))
			}
		}
		if c.Subject.Kind == SubjectRedirect && c.Workload.Protocol != ProtocolTCP {
			errs = append(errs, errors.New("redirect only supports TCP workloads"))
		}
		if c.Subject.Kind == SubjectTProxy && (c.Subject.Mark == 0 || c.Subject.RouteTable < 1 || c.Subject.RulePriority < 1) {
			errs = append(errs, errors.New("tproxy mark, route_table and rule_priority must be positive"))
		}
	}
	if c.Subject.Kind == SubjectTun || c.Subject.Kind == SubjectTunAuto {
		if c.Execution.WorkerUID == nil {
			errs = append(errs, errors.New("execution.worker_uid is required for tun isolation"))
		}
		if c.Subject.TunName == "" || len(c.Subject.TunName) > 15 || strings.ContainsAny(c.Subject.TunName, `/\\`) {
			errs = append(errs, errors.New("subject.tun_name must be a Linux interface name of at most 15 characters"))
		}
		if len(c.Subject.TunAddress) == 0 {
			errs = append(errs, errors.New("subject.tun_address is required for tun subjects"))
		} else {
			for _, address := range c.Subject.TunAddress {
				if _, _, err := net.ParseCIDR(address); err != nil {
					errs = append(errs, fmt.Errorf("subject.tun_address %q: %w", address, err))
				}
			}
		}
		if c.Subject.MTU < 1280 || c.Subject.MTU > 65535 {
			errs = append(errs, errors.New("subject.mtu must be between 1280 and 65535"))
		}
	}
	if c.Subject.Kind == SubjectDirect {
		if _, _, err := net.SplitHostPort(c.Subject.Listen); err != nil {
			errs = append(errs, fmt.Errorf("subject.listen: %w", err))
		} else if !hostIsLoopback(c.Subject.Listen) {
			errs = append(errs, errors.New("subject.listen must use a loopback IP for the direct baseline"))
		}
		if host, _, err := net.SplitHostPort(c.Subject.Target); err != nil {
			errs = append(errs, fmt.Errorf("subject.target: %w", err))
		} else if net.ParseIP(host) == nil {
			errs = append(errs, errors.New("subject.target must use an IP literal"))
		}
		if c.Workload.Target != c.Subject.Listen {
			errs = append(errs, errors.New("workload.target must equal subject.listen for the direct baseline"))
		}
	}
	if (c.Subject.Kind == SubjectEBPFTC || c.Subject.Kind == SubjectEBPFCgroup) && len(c.Subject.IncludeUID) == 0 {
		errs = append(errs, errors.New("subject.include_uid is required for eBPF benchmark isolation"))
	}
	if c.Subject.Kind == SubjectEBPFTC && c.Subject.CgroupPath != "" {
		errs = append(errs, errors.New("subject.cgroup_path is only valid for ebpf-cgroup"))
	}
	if c.Subject.Kind == SubjectEBPFCgroup {
		if !validCgroupPath(c.Subject.CgroupPath) {
			errs = append(errs, errors.New("subject.cgroup_path must name an absolute dedicated child below /sys/fs/cgroup"))
		}
		if len(c.Subject.IncludeUID) != 1 || c.Execution.WorkerUID == nil || c.Subject.IncludeUID[0] != *c.Execution.WorkerUID {
			errs = append(errs, errors.New("ebpf-cgroup requires one include_uid equal to execution.worker_uid"))
		}
	}
	if c.Subject.Kind == SubjectEBPFTC {
		if len(c.Subject.IncludeUID) != 1 || c.Execution.WorkerUID == nil || c.Subject.IncludeUID[0] != *c.Execution.WorkerUID {
			errs = append(errs, errors.New("ebpf-tc requires one include_uid equal to execution.worker_uid"))
		}
	}
	if c.Subject.Kind == SubjectEBPFTC || c.Subject.Kind == SubjectEBPFCgroup {
		if _, _, err := net.SplitHostPort(c.Subject.APIListen); err != nil {
			errs = append(errs, fmt.Errorf("subject.api_listen: %w", err))
		} else if !hostIsLoopback(c.Subject.APIListen) {
			errs = append(errs, errors.New("subject.api_listen must use a loopback IP"))
		}
		if c.Subject.APIToken == "" {
			errs = append(errs, errors.New("subject.api_token is required for eBPF diagnostics"))
		}
	}
	return errors.Join(errs...)
}

func validCgroupPath(value string) bool {
	if !path.IsAbs(value) {
		return false
	}
	const cgroupRoot = "/sys/fs/cgroup"
	cleaned := path.Clean(value)
	return strings.HasPrefix(cleaned, cgroupRoot+"/")
}

func hostIsLoopback(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func validateMode(network WorkloadProtocol, mode WorkloadMode) error {
	switch network {
	case ProtocolTCP:
		if mode == ModeEcho || mode == ModeBulkUpload || mode == ModeBulkDownload || mode == ModeShort || mode == ModeIdle || mode == ModeStandby {
			return nil
		}
	case ProtocolUDP:
		if mode == ModeEcho || mode == ModePPS {
			return nil
		}
	}
	return fmt.Errorf("mode %q is not valid for %s", mode, network)
}

func ReadConfig(path string) (Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return Config{}, err
	}
	defer f.Close()
	decoder := json.NewDecoder(f)
	decoder.DisallowUnknownFields()
	var config Config
	if err = decoder.Decode(&config); err != nil {
		return Config{}, err
	}
	if err = ensureEOF(decoder); err != nil {
		return Config{}, err
	}
	config.ApplyDefaults()
	return config, config.Validate()
}

func ensureEOF(decoder *json.Decoder) error {
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("configuration contains multiple JSON values")
		}
		return err
	}
	return nil
}

func WriteJSON(path string, value any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".inbound-bench-*.tmp")
	if err != nil {
		return err
	}
	temporaryName := temporary.Name()
	defer os.Remove(temporaryName)
	encoder := json.NewEncoder(temporary)
	encoder.SetIndent("", "  ")
	if err = encoder.Encode(value); err == nil {
		err = temporary.Sync()
	}
	if closeErr := temporary.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(temporaryName, path)
}

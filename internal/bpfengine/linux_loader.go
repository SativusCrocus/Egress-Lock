//go:build linux

package bpfengine

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

// ABI-aligned binary structs matching bpf/egress_lock.h.
type rawConfig struct {
	Mode                 uint32
	BlockMetadata        uint32
	BlockUnlistedDoHDoT  uint32
	DNSStubPort          uint32
	DNSRedirectEnabled   uint32
	EmitAllowedEvents    uint32
}

type rawExecIdentity struct {
	BinaryID     uint32
	Flags        uint32
	Dev          uint64
	Inode        uint64
	CtimeNS      uint64
	Comm         [16]byte
	ScriptPrefix [64]byte
}

type rawExactKey struct {
	BinaryID uint32
	Family   uint8
	Proto    uint8
	DstPort  uint16
	DstIP    [16]byte
}

type rawCIDRKey struct {
	PrefixLen uint32
	BinaryID  uint32
	Family    uint8
	Proto     uint8
	DstPort   uint16
	DstIP     [16]byte
}

type rawAllowVal struct {
	RuleID    uint32
	Flags     uint32
	ExpiresNS uint64
}

type rawRateBucket struct {
	TokensMilli   uint64
	LastRefillNS  uint64
	MaxConnPerMin uint32
	Burst         uint32
	DroppedCount  uint64
}

type rawDNSOrigDest struct {
	Family   uint8
	Proto    uint8
	OrigPort uint16
	TGID     uint32
	BinaryID uint32
	Pad      uint32
	OrigIP   [16]byte
}

type rawEgressEvent struct {
	TimestampNS uint64
	TGID        uint32
	BinaryID    uint32
	RuleID      uint32
	DstPort     uint16
	Family      uint8
	Proto       uint8
	Action      uint8
	Reason      uint8
	Pad         uint16
	DstIP       [16]byte
	Comm        [16]byte
}

// LinuxEngine loads and attaches the real CO-RE eBPF programs via cilium/ebpf.
type LinuxEngine struct {
	coll  *ebpf.Collection
	links []link.Link
	rd    *ringbuf.Reader

	configMap     *ebpf.Map
	execMap       *ebpf.Map
	exactAllowMap *ebpf.Map
	cidrAllowMap  *ebpf.Map
	rateBucketMap *ebpf.Map
	dnsOrigMap    *ebpf.Map
	eventsMap     *ebpf.Map

	mu     sync.Mutex
	closed bool
}

// LoadLinuxEngine loads an ELF eBPF object from elfPath (or raw bytes) and attaches:
//   - raw_tracepoint/sched_process_exec
//   - cgroup/connect4, cgroup/connect6, cgroup/sendmsg4, cgroup/sendmsg6 (with BPF_F_ALLOW_MULTI)
func LoadLinuxEngine(elfPath string, cgroupPath string) (*LinuxEngine, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock rlimit: %w", err)
	}

	raw, err := os.ReadFile(elfPath)
	if err != nil {
		return nil, fmt.Errorf("read eBPF ELF %s: %w", elfPath, err)
	}

	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("load eBPF collection spec: %w", err)
	}

	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, fmt.Errorf("instantiate eBPF collection: %w", err)
	}

	eng := &LinuxEngine{
		coll:          coll,
		configMap:     coll.Maps["config_map"],
		execMap:       coll.Maps["exec_map"],
		exactAllowMap: coll.Maps["exact_allow_map"],
		cidrAllowMap:  coll.Maps["cidr_allow_map"],
		rateBucketMap: coll.Maps["rate_bucket_map"],
		dnsOrigMap:    coll.Maps["dns_orig_map"],
		eventsMap:     coll.Maps["events"],
	}

	cleanup := func(cause error) (*LinuxEngine, error) {
		_ = eng.Close()
		return nil, cause
	}

	if prog := coll.Programs["handle_sched_process_exec"]; prog != nil {
		tp, err := link.AttachRawTracepoint(link.RawTracepointOptions{
			Name:    "sched_process_exec",
			Program: prog,
		})
		if err != nil {
			return cleanup(fmt.Errorf("attach raw_tracepoint/sched_process_exec: %w", err))
		}
		eng.links = append(eng.links, tp)
	}

	attachSpecs := []struct {
		name string
		typ  ebpf.AttachType
	}{
		{"egress_connect4", ebpf.AttachCGroupInet4Connect},
		{"egress_connect6", ebpf.AttachCGroupInet6Connect},
		{"egress_sendmsg4", ebpf.AttachCGroupUDP4Sendmsg},
		{"egress_sendmsg6", ebpf.AttachCGroupUDP6Sendmsg},
	}

	if cgroupPath == "" {
		cgroupPath = "/sys/fs/cgroup"
	}

	for _, s := range attachSpecs {
		prog := coll.Programs[s.name]
		if prog == nil {
			continue
		}
		l, err := link.AttachCgroup(link.CgroupOptions{
			Path:    cgroupPath,
			Attach:  s.typ,
			Program: prog,
		})
		if err != nil {
			return cleanup(fmt.Errorf("attach %s to %s: %w", s.name, cgroupPath, err))
		}
		eng.links = append(eng.links, l)
	}

	if eng.eventsMap != nil {
		rd, err := ringbuf.NewReader(eng.eventsMap)
		if err != nil {
			return cleanup(fmt.Errorf("open ringbuf reader: %w", err))
		}
		eng.rd = rd
	}

	return eng, nil
}

func (e *LinuxEngine) SetConfig(cfg Config) error {
	key := uint32(0)
	val := rawConfig{
		Mode:                uint32(cfg.Mode),
		BlockMetadata:       boolToU32(cfg.BlockMetadata),
		BlockUnlistedDoHDoT: boolToU32(cfg.BlockUnlistedDoHDoT),
		DNSStubPort:         uint32(cfg.DNSStubPort),
		DNSRedirectEnabled:  boolToU32(cfg.DNSRedirectEnabled),
		EmitAllowedEvents:   boolToU32(cfg.EmitAllowedEvents),
	}
	return e.configMap.Update(key, val, ebpf.UpdateAny)
}

func (e *LinuxEngine) RegisterExec(tgid uint32, binaryID uint32, comm string) error {
	if binaryID == 0 {
		binaryID = 1
	}
	var val rawExecIdentity
	val.BinaryID = binaryID
	copy(val.Comm[:], comm)
	return e.execMap.Update(tgid, val, ebpf.UpdateAny)
}

func (e *LinuxEngine) UpsertExactAllow(entry ExactRuleEntry) error {
	key := encodeExactKey(entry.BinaryID, entry.DstIP, entry.DstPort, entry.Proto)
	val := rawAllowVal{
		RuleID:    entry.RuleID,
		ExpiresNS: deadlineToKtimeNS(entry.ExpiresAt),
	}
	return e.exactAllowMap.Update(key, val, ebpf.UpdateAny)
}

func (e *LinuxEngine) DeleteExactAllow(binaryID uint32, dstIP netip.Addr, dstPort uint16, proto uint8) error {
	key := encodeExactKey(binaryID, dstIP, dstPort, proto)
	err := e.exactAllowMap.Delete(key)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	return err
}

func (e *LinuxEngine) UpsertCIDRAllow(entry CIDRRuleEntry) error {
	p := entry.Prefix.Masked()
	addr := p.Addr().Unmap()
	var key rawCIDRKey
	key.BinaryID = entry.BinaryID
	key.Proto = entry.Proto
	key.DstPort = entry.DstPort
	if addr.Is4() {
		key.Family = 2
		key.PrefixLen = uint32(64 + p.Bits())
		b4 := addr.As4()
		copy(key.DstIP[:4], b4[:])
	} else {
		key.Family = 10
		key.PrefixLen = uint32(64 + p.Bits())
		b16 := addr.As16()
		copy(key.DstIP[:], b16[:])
	}
	val := rawAllowVal{
		RuleID:    entry.RuleID,
		ExpiresNS: deadlineToKtimeNS(entry.ExpiresAt),
	}
	return e.cidrAllowMap.Update(key, val, ebpf.UpdateAny)
}

func (e *LinuxEngine) SetRateBucket(cfg RateBucketConfig) error {
	burst := cfg.Burst
	if burst == 0 {
		burst = cfg.MaxConnPerMin
	}
	val := rawRateBucket{
		TokensMilli:   uint64(burst) * 1000,
		LastRefillNS:  monotonicNowNS(),
		MaxConnPerMin: cfg.MaxConnPerMin,
		Burst:         burst,
	}
	return e.rateBucketMap.Update(cfg.RuleID, val, ebpf.UpdateAny)
}

func (e *LinuxEngine) PutDNSOrig(dest DNSOrigDest) error {
	var val rawDNSOrigDest
	val.Proto = dest.Proto
	val.OrigPort = dest.OrigPort
	val.TGID = dest.TGID
	val.BinaryID = dest.BinaryID
	addr := dest.OrigIP.Unmap()
	if addr.Is4() {
		val.Family = 2
		b4 := addr.As4()
		copy(val.OrigIP[:4], b4[:])
	} else {
		val.Family = 10
		b16 := addr.As16()
		copy(val.OrigIP[:], b16[:])
	}
	return e.dnsOrigMap.Update(dest.Cookie, val, ebpf.UpdateAny)
}

func (e *LinuxEngine) LookupDNSOrig(cookie uint64) (DNSOrigDest, bool) {
	var val rawDNSOrigDest
	if err := e.dnsOrigMap.Lookup(cookie, &val); err != nil {
		return DNSOrigDest{}, false
	}
	var ip netip.Addr
	if val.Family == 2 {
		ip = netip.AddrFrom4([4]byte{val.OrigIP[0], val.OrigIP[1], val.OrigIP[2], val.OrigIP[3]})
	} else {
		ip = netip.AddrFrom16(val.OrigIP)
	}
	return DNSOrigDest{
		Cookie:   cookie,
		OrigIP:   ip,
		OrigPort: val.OrigPort,
		Proto:    val.Proto,
		TGID:     val.TGID,
		BinaryID: val.BinaryID,
	}, true
}

func (e *LinuxEngine) Events(ctx context.Context) (<-chan Event, error) {
	if e.rd == nil {
		return nil, fmt.Errorf("ringbuf reader not initialized")
	}
	ch := make(chan Event, 256)
	go func() {
		defer close(ch)
		for {
			select {
			case <-ctx.Done():
				return
			default:
			}
			rec, err := e.rd.Read()
			if err != nil {
				if errors.Is(err, ringbuf.ErrClosed) {
					return
				}
				continue
			}
			var raw rawEgressEvent
			if err := binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &raw); err != nil {
				continue
			}
			var ip netip.Addr
			if raw.Family == 2 {
				ip = netip.AddrFrom4([4]byte{raw.DstIP[0], raw.DstIP[1], raw.DstIP[2], raw.DstIP[3]})
			} else {
				ip = netip.AddrFrom16(raw.DstIP)
			}
			comm := string(bytes.TrimRight(raw.Comm[:], "\x00"))
			ev := Event{
				Timestamp: time.Now(),
				TGID:      raw.TGID,
				BinaryID:  raw.BinaryID,
				RuleID:    raw.RuleID,
				DstIP:     ip,
				DstPort:   raw.DstPort,
				Proto:     raw.Proto,
				Action:    Action(raw.Action),
				Reason:    Reason(raw.Reason),
				Comm:      comm,
			}
			select {
			case ch <- ev:
			case <-ctx.Done():
				return
			}
		}
	}()
	return ch, nil
}

func (e *LinuxEngine) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil
	}
	e.closed = true
	if e.rd != nil {
		_ = e.rd.Close()
	}
	for _, l := range e.links {
		_ = l.Close()
	}
	if e.coll != nil {
		e.coll.Close()
	}
	return nil
}

func encodeExactKey(binaryID uint32, dstIP netip.Addr, dstPort uint16, proto uint8) rawExactKey {
	addr := dstIP.Unmap()
	var key rawExactKey
	key.BinaryID = binaryID
	key.Proto = proto
	key.DstPort = dstPort
	if addr.Is4() {
		key.Family = 2
		b4 := addr.As4()
		copy(key.DstIP[:4], b4[:])
	} else {
		key.Family = 10
		b16 := addr.As16()
		copy(key.DstIP[:], b16[:])
	}
	return key
}

func boolToU32(b bool) uint32 {
	if b {
		return 1
	}
	return 0
}

func monotonicNowNS() uint64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return uint64(time.Now().UnixNano())
	}
	return uint64(ts.Sec)*1_000_000_000 + uint64(ts.Nsec)
}

func deadlineToKtimeNS(t time.Time) uint64 {
	if t.IsZero() {
		return 0
	}
	delta := time.Until(t)
	if delta <= 0 {
		return 1
	}
	return monotonicNowNS() + uint64(delta.Nanoseconds())
}

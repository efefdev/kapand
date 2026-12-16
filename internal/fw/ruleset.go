//go:build linux

package fw

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/google/nftables/userdata"
	"golang.org/x/sys/unix"
)

// Object names are part of the on-kernel contract: other code finds objects by them and admins see them in nft output.
const (
	setAllow4    = "allow4"
	setAllow6    = "allow6"
	setStatic4   = "static4"
	setStatic6   = "static6"
	setProtected = "protected"
	setTrusted   = "trusted"
	setKnock4    = "knock4"
	setKnock6    = "knock6"
	chainPre     = "pre"
	chainInput   = "input"
	chainHost    = "host"
	chainGuard   = "guard"
	counterDrop  = "dropped"
)

// Per-source knock meters. An element outlives its token bucket's refill time (burst/rate = 2s), so expiry never hands out a fresh burst early.
const (
	meterSize    = 16384
	meterTimeout = 10 * time.Second
)

// ipv6Prefix64 masks an IPv6 address to its /64, the smallest block a single host or subscriber usually controls.
var ipv6Prefix64 = []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0}

// chainPriority sits after conntrack (-200) and before destination NAT (-100) so published ports are seen with their original port,
// and before filter tables (0) so no one can drop a knock first.
const chainPriority = -150

// Concatenations use 32-bit registers; single values use the legacy 128-bit register 1.
const (
	reg1  = unix.NFT_REG_1
	reg32 = unix.NFT_REG32_00
)

const (
	offIPv4Saddr = 12
	offIPv6Saddr = 8
	offThDport   = 2 // destination port in TCP, UDP, UDP-Lite, SCTP and DCCP
)

// setIDs gives batch-local set IDs; the google/nftables package global would race across Conns.
var setIDs atomic.Uint32

func nextSetID() uint32 { return setIDs.Add(1) }

func inetTable(name string) *nftables.Table {
	return &nftables.Table{Name: name, Family: nftables.TableFamilyINet}
}

// setRef returns a handle on an existing named set; HasTimeout makes google/nftables emit per-element timeouts.
func setRef(table, name string) *nftables.Set {
	return &nftables.Set{
		Table:      inetTable(table),
		Name:       name,
		HasTimeout: name == setAllow4 || name == setAllow6,
	}
}

var (
	typeAllow4 = nftables.MustConcatSetType(nftables.TypeIPAddr, nftables.TypeInetProto, nftables.TypeInetService)
	typeAllow6 = nftables.MustConcatSetType(nftables.TypeIP6Addr, nftables.TypeInetProto, nftables.TypeInetService)
	typePort   = nftables.MustConcatSetType(nftables.TypeInetProto, nftables.TypeInetService)
)

type carriedGrant struct {
	set     string
	key     []byte
	timeout time.Duration
}

// buildRuleset queues the messages that atomically replace the table. The leading create makes the delete valid on first install.
func buildRuleset(c *nftables.Conn, n *normalized, carried []carriedGrant, dropped nftables.CounterObj) error {
	t := inetTable(n.table)
	c.AddTable(t)
	c.DelTable(t)
	c.AddTable(t)

	// The drop counter keeps its value across reloads.
	c.AddObj(&nftables.CounterObj{Table: t, Name: counterDrop, Packets: dropped.Packets, Bytes: dropped.Bytes})

	sets := map[string]*nftables.Set{}
	addSet := func(s *nftables.Set, elems []nftables.SetElement) error {
		s.Table = t
		s.ID = nextSetID()
		if err := c.AddSet(s, elems); err != nil {
			return fmt.Errorf("set %s: %w", s.Name, err)
		}
		sets[s.Name] = s
		return nil
	}

	// NFT_SET_CONCAT stays unset: it selects pipapo (Linux 5.7+), which older kernels reject; a plain hash set handles exact concatenations.
	var allow4, allow6 []nftables.SetElement
	for _, g := range carried {
		e := nftables.SetElement{Key: g.key, Timeout: g.timeout}
		if g.set == setAllow4 {
			allow4 = append(allow4, e)
		} else {
			allow6 = append(allow6, e)
		}
	}
	// An add beyond Size fails with ENFILE, which Grant reports as ErrSetFull.
	if err := addSet(&nftables.Set{Name: setAllow4, KeyType: typeAllow4, HasTimeout: true, Size: maxGrants}, allow4); err != nil {
		return err
	}
	if err := addSet(&nftables.Set{Name: setAllow6, KeyType: typeAllow6, HasTimeout: true, Size: maxGrants}, allow6); err != nil {
		return err
	}

	if err := addSet(&nftables.Set{Name: setStatic4, KeyType: nftables.TypeIPAddr, Interval: true, KeyByteOrder: binaryutil.BigEndian}, intervalSetElements(n.static4)); err != nil {
		return err
	}
	if err := addSet(&nftables.Set{Name: setStatic6, KeyType: nftables.TypeIP6Addr, Interval: true, KeyByteOrder: binaryutil.BigEndian}, intervalSetElements(n.static6)); err != nil {
		return err
	}

	var prot []nftables.SetElement
	for _, p := range n.protected {
		prot = append(prot, nftables.SetElement{Key: portKey(p)})
	}
	if err := addSet(&nftables.Set{Name: setProtected, KeyType: typePort}, prot); err != nil {
		return err
	}

	var trusted []nftables.SetElement
	for _, name := range n.trusted {
		trusted = append(trusted, nftables.SetElement{Key: ifNameKey(name)})
	}
	// Host byte order in userdata makes nft print the names as strings.
	if err := addSet(&nftables.Set{Name: setTrusted, KeyType: nftables.TypeIFName, KeyByteOrder: binaryutil.NativeEndian}, trusted); err != nil {
		return err
	}

	for _, s := range []*nftables.Set{
		{Name: setKnock4, KeyType: nftables.TypeIPAddr},
		{Name: setKnock6, KeyType: nftables.TypeIP6Addr},
	} {
		s.Dynamic, s.HasTimeout, s.Timeout, s.Size = true, true, meterTimeout, meterSize
		if err := addSet(s, nil); err != nil {
			return err
		}
	}

	// Regular chains must exist before a rule jumps to them.
	guard := c.AddChain(&nftables.Chain{Name: chainGuard, Table: t})
	host := c.AddChain(&nftables.Chain{Name: chainHost, Table: t})
	accept := nftables.ChainPolicyAccept
	base := func(name string, hook *nftables.ChainHook) *nftables.Chain {
		return c.AddChain(&nftables.Chain{
			Name:     name,
			Table:    t,
			Type:     nftables.ChainTypeFilter,
			Hooknum:  hook,
			Priority: nftables.ChainPriorityRef(chainPriority),
			Policy:   &accept,
		})
	}
	pre := base(chainPre, nftables.ChainHookPrerouting)
	input := base(chainInput, nftables.ChainHookInput)

	for _, ch := range []struct {
		chain *nftables.Chain
		rules []*nftables.Rule
	}{
		{pre, preRules()},
		{input, inputRules()},
		{host, hostRules(n, sets)},
		{guard, guardRules(sets)},
	} {
		for _, r := range ch.rules {
			r.Table, r.Chain = t, ch.chain
			c.AddRule(r)
		}
	}
	return nil
}

func intervalSetElements(prefixes []netip.Prefix) []nftables.SetElement {
	var out []nftables.SetElement
	for _, e := range intervalElements(prefixes) {
		out = append(out, nftables.SetElement{Key: e.key, IntervalEnd: e.end})
	}
	return out
}

func comment(s string) []byte { return userdata.AppendString(nil, userdata.TypeComment, s) }

func rule(note string, exprs ...expr.Any) *nftables.Rule {
	return &nftables.Rule{Exprs: exprs, UserData: comment(note)}
}

func verdict(k expr.VerdictKind) *expr.Verdict { return &expr.Verdict{Kind: k} }

func lookup(set *nftables.Set, sreg uint32) *expr.Lookup {
	return &expr.Lookup{SourceRegister: sreg, SetName: set.Name, SetID: set.ID}
}

// matchNFProto restricts a rule to IPv4 or IPv6; without it a network-header load would read garbage.
func matchNFProto(proto byte) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: reg1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: reg1, Data: []byte{proto}},
	}
}

func loadSaddr(v6 bool, reg uint32) *expr.Payload {
	if v6 {
		return &expr.Payload{DestRegister: reg, Base: expr.PayloadBaseNetworkHeader, Offset: offIPv6Saddr, Len: 16}
	}
	return &expr.Payload{DestRegister: reg, Base: expr.PayloadBaseNetworkHeader, Offset: offIPv4Saddr, Len: 4}
}

func loadDport(reg uint32) *expr.Payload {
	return &expr.Payload{DestRegister: reg, Base: expr.PayloadBaseTransportHeader, Offset: offThDport, Len: 2}
}

func be16(v uint16) []byte { return binary.BigEndian.AppendUint16(nil, v) }

func established() *nftables.Rule {
	// RELATED is left out: a conntrack helper expectation must not open a protected port. ICMP errors carry no port and pass anyway.
	return rule("established flows stay up",
		&expr.Ct{Register: reg1, Key: expr.CtKeySTATE},
		&expr.Bitwise{
			SourceRegister: reg1, DestRegister: reg1, Len: 4,
			Mask: binaryutil.NativeEndian.PutUint32(expr.CtStateBitESTABLISHED),
			Xor:  make([]byte, 4),
		},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: reg1, Data: make([]byte, 4)},
		verdict(expr.VerdictAccept),
	)
}

// daddrType loads the route type of the destination from the main routing tables.
func daddrType() *expr.Fib { return &expr.Fib{Register: reg1, FlagDADDR: true, ResultADDRTYPE: true} }

var rtnUnicast = binaryutil.NativeEndian.PutUint32(unix.RTN_UNICAST)

// preRules sends everything addressed to this host, including broadcast, multicast and anycast, through the host chain before NAT.
func preRules() []*nftables.Rule {
	return []*nftables.Rule{
		established(),
		rule("routed traffic passes",
			daddrType(),
			&expr.Cmp{Op: expr.CmpOpEq, Register: reg1, Data: rtnUnicast},
			verdict(expr.VerdictAccept),
		),
		rule("traffic to this host", &expr.Verdict{Kind: expr.VerdictGoto, Chain: chainHost}),
	}
}

// inputRules catch local deliveries that prerouting took for routed traffic, e.g. addresses in a VRF or a policy-routing table.
func inputRules() []*nftables.Rule {
	return []*nftables.Rule{
		established(),
		rule("already checked at prerouting",
			daddrType(),
			&expr.Cmp{Op: expr.CmpOpNeq, Register: reg1, Data: rtnUnicast},
			verdict(expr.VerdictAccept),
		),
		rule("local delivery outside the main routing table", &expr.Verdict{Kind: expr.VerdictGoto, Chain: chainHost}),
	}
}

// hostRules filter traffic for this host; rule order matters.
func hostRules(n *normalized, sets map[string]*nftables.Set) []*nftables.Rule {
	var rules []*nftables.Rule

	// Knocks go to NFLOG and are dropped so nothing answers on the SPA port; they precede the exemptions so all sources look alike.
	spa := func() []expr.Any {
		return []expr.Any{
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: reg1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: reg1, Data: []byte{unix.IPPROTO_UDP}},
			loadDport(reg1),
			&expr.Cmp{Op: expr.CmpOpEq, Register: reg1, Data: be16(n.spaPort)},
		}
	}
	// A source over its own rate is dropped. When the meter is full the dynset does not match, so new sources still face the global limit:
	// dropping them would let a spoofed flood lock everyone out, and passing them unlimited would undo the global limit.
	meter := func(v6 bool) []expr.Any {
		proto, set := byte(unix.NFPROTO_IPV4), sets[setKnock4]
		key := []expr.Any{loadSaddr(v6, reg1)}
		if v6 {
			proto, set = unix.NFPROTO_IPV6, sets[setKnock6]
			key = append(key, &expr.Bitwise{SourceRegister: reg1, DestRegister: reg1, Len: 16, Mask: ipv6Prefix64, Xor: make([]byte, 16)})
		}
		e := append(spa(), matchNFProto(proto)...)
		e = append(e, key...)
		return append(e,
			&expr.Dynset{
				SrcRegKey: reg1,
				SetName:   set.Name,
				SetID:     set.ID,
				Operation: unix.NFT_DYNSET_OP_UPDATE,
				Exprs:     []expr.Any{&expr.Limit{Type: expr.LimitTypePkts, Rate: uint64(n.perSrc), Over: true, Unit: expr.LimitTimeSecond, Burst: 2 * n.perSrc}},
			},
			verdict(expr.VerdictDrop),
		)
	}
	rules = append(rules,
		rule("one source cannot use up the knock budget (IPv4)", meter(false)...),
		rule("one source cannot use up the knock budget (IPv6 /64)", meter(true)...),
		rule("copy knocks to the daemon", append(spa(),
			&expr.Limit{Type: expr.LimitTypePkts, Rate: uint64(n.rateLimit), Unit: expr.LimitTimeSecond, Burst: 2 * n.rateLimit},
			&expr.Log{Key: 1 << unix.NFTA_LOG_GROUP, Group: n.logGroup},
		)...),
		rule("knocks are never answered", append(spa(), verdict(expr.VerdictDrop))...),
	)

	rules = append(rules, rule("trusted interfaces",
		&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: reg1},
		lookup(sets[setTrusted], reg1),
		verdict(expr.VerdictAccept),
	))

	rules = append(rules, rule("static allow (IPv4)", append(matchNFProto(unix.NFPROTO_IPV4),
		loadSaddr(false, reg1),
		lookup(sets[setStatic4], reg1),
		verdict(expr.VerdictAccept),
	)...))
	rules = append(rules, rule("static allow (IPv6)", append(matchNFProto(unix.NFPROTO_IPV6),
		loadSaddr(true, reg1),
		lookup(sets[setStatic6], reg1),
		verdict(expr.VerdictAccept),
	)...))

	// Protected ports go to the guard; the rest falls through to policy accept. A non-first fragment fails the payload load
	// and is accepted: it carries no port, and conntrack reassembles fragments earlier (priority -400).
	rules = append(rules, rule("protected ports need a grant",
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: reg32},
		loadDport(reg32+1),
		lookup(sets[setProtected], reg32),
		&expr.Verdict{Kind: expr.VerdictGoto, Chain: chainGuard},
	))
	return rules
}

func guardRules(sets map[string]*nftables.Set) []*nftables.Rule {
	grant := func(v6 bool, set *nftables.Set) []expr.Any {
		proto, addrRegs := byte(unix.NFPROTO_IPV4), uint32(1)
		if v6 {
			proto, addrRegs = unix.NFPROTO_IPV6, 4
		}
		return append(matchNFProto(proto),
			loadSaddr(v6, reg32),
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: reg32 + addrRegs},
			loadDport(reg32+addrRegs+1),
			lookup(set, reg32),
			verdict(expr.VerdictAccept),
		)
	}
	return []*nftables.Rule{
		rule("granted (IPv4)", grant(false, sets[setAllow4])...),
		rule("granted (IPv6)", grant(true, sets[setAllow6])...),
		rule("everything else on a protected port",
			&expr.Objref{Type: int(nftables.ObjTypeCounter), Name: counterDrop},
			verdict(expr.VerdictDrop),
		),
	}
}

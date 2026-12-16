//go:build linux

package fw

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/google/nftables/userdata"
	"golang.org/x/sys/unix"

	"github.com/efefdev/kapand/internal/model"
)

// Severity ranks a doctor finding.
type Severity int

const (
	Info Severity = iota
	Warn
	Problem
)

func (s Severity) String() string {
	switch s {
	case Info:
		return "info"
	case Warn:
		return "warn"
	case Problem:
		return "problem"
	}
	return fmt.Sprintf("severity(%d)", int(s))
}

// Finding is one doctor result: a short title and an actionable detail.
type Finding struct {
	Severity Severity
	Title    string
	Detail   string
}

var (
	procIPForward    = "/proc/sys/net/ipv4/ip_forward"
	procBridgeNF     = "/proc/sys/net/bridge/bridge-nf-call-iptables"
	procLegacyTables = "/proc/net/ip_tables_names"
	dockerSockets    = []string{"/run/docker.sock", "/var/run/docker.sock"}
	nftablesConfs    = []string{"/etc/nftables.conf", "/etc/sysconfig/nftables.conf"}
)

// Diagnose checks the host for things that keep kapand from working or that
// risk locking the admin out. It never changes anything.
func Diagnose(spec Spec) []Finding {
	var out []Finding
	add := func(s Severity, title, detail string, args ...any) {
		out = append(out, Finding{Severity: s, Title: title, Detail: fmt.Sprintf(detail, args...)})
	}

	n, err := spec.normalize()
	if err != nil {
		add(Problem, "Firewall configuration is invalid", "%v. Fix the [firewall]/[spa]/[[protected]] settings in the config.", err)
		return out
	}

	c, err := newConn()
	if err != nil {
		add(Problem, "nf_tables is not usable", "%v.", err)
		return out
	}
	tables, err := c.ListTables()
	if err != nil {
		switch {
		case errors.Is(err, unix.EPERM), errors.Is(err, unix.EACCES):
			add(Problem, "nf_tables is not accessible", "Permission denied (%v). Run as root or with CAP_NET_ADMIN.", err)
		default:
			add(Problem, "nf_tables is not usable", "%v. The kernel needs nf_tables (try `modprobe nf_tables`); kapand does not work with legacy iptables only.", err)
		}
		return out
	}

	ifaces := interfaceNames()
	docker := dockerDetected(ifaces)

	ours := slices.ContainsFunc(tables, func(t *nftables.Table) bool {
		return t.Name == n.table && t.Family == nftables.TableFamilyINet
	})
	if !ours {
		add(Warn, "kapand's table is not installed",
			"Table inet %s does not exist, so protected ports are not hidden right now. Start kapand (`kapan start`).", n.table)
	} else if diffs, err := inspectTable(c, n); err != nil {
		add(Warn, "kapand's table could not be inspected", "%v.", err)
	} else if len(diffs) > 0 {
		add(Warn, "kapand's table differs from the configuration",
			"%s. Restart or reload kapand to re-apply the rules.", strings.Join(diffs, "; "))
	} else {
		add(Info, "kapand's table matches the configuration", "Table inet %s is installed as configured.", n.table)
	}

	if len(n.trusted) == 1 && len(n.static4)+len(n.static6) == 0 {
		add(Warn, "No way in without a knock",
			"There is no static_allow prefix and no trusted interface besides lo. If knocking fails (lost key, clock skew, daemon down), the only way back is the console. Add a management network to static_allow or a VPN interface to trusted_interfaces.")
	}

	var untrusted []string
	for _, name := range ifaces {
		if looksLikeTunnelOrBridge(name) && !slices.Contains(n.trusted, name) {
			untrusted = append(untrusted, name)
		}
	}
	if len(untrusted) > 0 {
		add(Info, "VPN or bridge interfaces are filtered",
			"%s %s not in trusted_interfaces, so protected ports need a knock there too. Add them if traffic on them is already trusted.",
			strings.Join(untrusted, ", "), pluralVerb(len(untrusted)))
	}

	out = append(out, otherFirewalls(c, n, tables, docker)...)
	out = append(out, nftablesServiceFindings()...)

	if docker {
		add(Info, "Docker detected",
			"Published container ports that are protected are covered: kapand matches before Docker's DNAT, on the original host port. Containers' own addresses are not filtered.")
	}

	if readSysctl(procIPForward) == "1" {
		add(Info, "IP forwarding is on",
			"kapand only filters traffic addressed to this host's own addresses. Traffic routed through it (to VMs, containers with their own addresses, other hosts) passes unfiltered.")
	}
	if vrfs := vrfDevices(); len(vrfs) > 0 {
		add(Info, "VRF devices exist",
			"%s. Addresses in a VRF are not local in the main routing table, so kapand checks traffic to them at the input hook instead of before NAT: protected ports stay closed, but a port published with DNAT inside a VRF is matched after translation, and trusted_interfaces may need to list the VRF device as well as its members.",
			strings.Join(vrfs, ", "))
	}
	out = append(out, natToProtected(c, n, tables)...)
	if readSysctl(procBridgeNF) == "1" && slices.ContainsFunc(ifaces, isBridgeName) {
		add(Info, "br_netfilter is active",
			"Bridged frames pass through kapand's chain but are only filtered when addressed to this host itself, so traffic between guests on a bridge is unaffected.")
	}
	return out
}

func vrfDevices() []string {
	out, err := exec.Command("ip", "-o", "link", "show", "type", "vrf").Output()
	if err != nil {
		return nil
	}
	var names []string
	for line := range strings.Lines(string(out)) {
		if f := strings.Fields(line); len(f) >= 2 {
			names = append(names, strings.TrimSuffix(strings.SplitN(f[1], "@", 2)[0], ":"))
		}
	}
	return names
}

// natToProtected finds redirects and local DNATs in other tables that lead to a protected port from an unprotected one.
// kapand matches the port before translation, so such a rule makes the protected service reachable without a knock.
func natToProtected(c *nftables.Conn, n *normalized, tables []*nftables.Table) []Finding {
	if len(n.protected) == 0 {
		return nil
	}
	local := map[string]bool{}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				if ip4 := ipn.IP.To4(); ip4 != nil {
					local[string(ip4)] = true
				} else {
					local[string(ipn.IP)] = true
				}
			}
		}
	}
	var out []Finding
	for _, tb := range tables {
		if tb.Name == n.table && tb.Family == nftables.TableFamilyINet {
			continue
		}
		chains, err := c.ListChainsOfTableFamily(tb.Family)
		if err != nil {
			continue
		}
		for _, ch := range chains {
			if ch.Table == nil || ch.Table.Name != tb.Name || ch.Type != nftables.ChainTypeNAT {
				continue
			}
			rules, err := c.GetRules(tb, ch)
			if err != nil {
				continue
			}
			for _, r := range rules {
				from, to, ok := natPorts(r.Exprs, local)
				if !ok {
					continue
				}
				if n.isProtected(to) && !n.isProtected(from) {
					out = append(out, Finding{Severity: Warn, Title: "A NAT rule leads to a protected port",
						Detail: fmt.Sprintf("%s %s chain %s sends %s to %s on this host. kapand matches the port before translation, so %s reaches the protected service without a knock. Protect %s as well, or remove the rule.",
							familyName(tb.Family), tb.Name, ch.Name, from, to, from, from)})
				}
			}
		}
	}
	return out
}

// natPorts reads `<proto> dport X redirect to :Y` or `dnat to <local address>:Y` from a rule body.
func natPorts(exprs []expr.Any, local map[string]bool) (from, to model.PortSpec, ok bool) {
	imm := map[uint32][]byte{}
	var proto byte
	var dport []byte
	lastLoad := ""
	for _, e := range exprs {
		switch v := e.(type) {
		case *expr.Meta:
			if v.Key == expr.MetaKeyL4PROTO {
				lastLoad = "proto"
			} else {
				lastLoad = ""
			}
		case *expr.Payload:
			lastLoad = ""
			if v.Base == expr.PayloadBaseTransportHeader && v.Offset == offThDport && v.Len == 2 {
				lastLoad = "dport"
			}
		case *expr.Cmp:
			if v.Op == expr.CmpOpEq && lastLoad == "proto" && len(v.Data) == 1 {
				proto = v.Data[0]
			}
			if v.Op == expr.CmpOpEq && lastLoad == "dport" && len(v.Data) == 2 {
				dport = v.Data
			}
			lastLoad = ""
		case *expr.Immediate:
			imm[v.Register] = v.Data
		case *expr.Redir:
			if p := imm[v.RegisterProtoMin]; len(p) == 2 {
				return natSpec(proto, dport, p)
			}
		case *expr.NAT:
			if v.Type == expr.NATTypeDestNAT && local[string(imm[v.RegAddrMin])] {
				if p := imm[v.RegProtoMin]; len(p) == 2 {
					return natSpec(proto, dport, p)
				}
			}
		}
	}
	return from, to, false
}

func natSpec(proto byte, dport, target []byte) (from, to model.PortSpec, ok bool) {
	var pr model.Proto
	switch proto {
	case unix.IPPROTO_TCP:
		pr = model.TCP
	case unix.IPPROTO_UDP:
		pr = model.UDP
	default:
		return from, to, false
	}
	if len(dport) != 2 {
		return from, to, false
	}
	from = model.PortSpec{Proto: pr, Port: uint16(dport[0])<<8 | uint16(dport[1])}
	to = model.PortSpec{Proto: pr, Port: uint16(target[0])<<8 | uint16(target[1])}
	return from, to, from != to
}

func pluralVerb(n int) string {
	if n == 1 {
		return "is"
	}
	return "are"
}

func interfaceNames() []string {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	names := make([]string, 0, len(ifs))
	for _, i := range ifs {
		names = append(names, i.Name)
	}
	return names
}

func isBridgeName(name string) bool {
	return name == "docker0" || strings.HasPrefix(name, "br-") || strings.HasPrefix(name, "vmbr") ||
		strings.HasPrefix(name, "virbr") || strings.HasPrefix(name, "lxdbr") || strings.HasPrefix(name, "cni")
}

func looksLikeTunnelOrBridge(name string) bool {
	return isBridgeName(name) || strings.HasPrefix(name, "tailscale") || strings.HasPrefix(name, "wg") ||
		strings.HasPrefix(name, "zt") || strings.HasPrefix(name, "nebula") || isNumbered(name, "tun")
}

// isNumbered matches prefix followed by digits only, so fallback devices like tunl0 are not mistaken for VPNs.
func isNumbered(name, prefix string) bool {
	rest, ok := strings.CutPrefix(name, prefix)
	if !ok || rest == "" {
		return false
	}
	for _, r := range rest {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func dockerDetected(ifaces []string) bool {
	if slices.Contains(ifaces, "docker0") {
		return true
	}
	for _, p := range dockerSockets {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}

func readSysctl(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func familyName(f nftables.TableFamily) string {
	switch f {
	case nftables.TableFamilyINet:
		return "inet"
	case nftables.TableFamilyIPv4:
		return "ip"
	case nftables.TableFamilyIPv6:
		return "ip6"
	case nftables.TableFamilyARP:
		return "arp"
	case nftables.TableFamilyBridge:
		return "bridge"
	case nftables.TableFamilyNetdev:
		return "netdev"
	}
	return fmt.Sprintf("family(%d)", f)
}

func protectedList(ps []model.PortSpec) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = p.String()
	}
	return strings.Join(s, ", ")
}

// kapand can only subtract access: an accept ends only our chain, while a drop anywhere is final.
func otherFirewalls(c *nftables.Conn, n *normalized, tables []*nftables.Table, docker bool) []Finding {
	var out []Finding
	if len(n.protected) == 0 {
		return nil
	}
	ports := protectedList(n.protected)

	chains, err := c.ListChains()
	if err == nil {
		for _, ch := range chains {
			if ch.Table == nil || ch.Hooknum == nil || ch.Policy == nil || *ch.Policy != nftables.ChainPolicyDrop {
				continue
			}
			if ch.Table.Name == n.table && ch.Table.Family == nftables.TableFamilyINet {
				continue
			}
			where := fmt.Sprintf("%s %s chain %s", familyName(ch.Table.Family), ch.Table.Name, ch.Name)
			switch *ch.Hooknum {
			case *nftables.ChainHookInput:
				out = append(out, Finding{Severity: Warn, Title: "Another firewall drops incoming traffic by default",
					Detail: fmt.Sprintf("%s has policy drop. Each protected port (%s) must also be allowed there (with UFW: `ufw allow <port>/<proto>`), or granted clients are still dropped.", where, ports)})
			case *nftables.ChainHookForward:
				if docker {
					out = append(out, Finding{Severity: Info, Title: "Forwarded traffic is dropped by default",
						Detail: fmt.Sprintf("%s has policy drop. Docker normally adds its own accepts for published ports; if a granted client cannot reach a container, allow the port there too.", where)})
				} else {
					out = append(out, Finding{Severity: Warn, Title: "Forwarded traffic is dropped by default",
						Detail: fmt.Sprintf("%s has policy drop. This only matters if a protected port is forwarded (DNAT) to a VM or container; then allow it there as well.", where)})
				}
			}
		}
	}

	if slices.ContainsFunc(tables, func(t *nftables.Table) bool { return t.Name == "firewalld" }) {
		out = append(out, Finding{Severity: Warn, Title: "firewalld is active",
			Detail: fmt.Sprintf("firewalld rejects ports not open in the active zone. Open each protected port (%s) there too, e.g. `firewall-cmd --permanent --add-port=22/tcp && firewall-cmd --reload`.", ports)})
	}

	if names := readSysctl(procLegacyTables); names != "" {
		out = append(out, Finding{Severity: Info, Title: "Legacy iptables rules are loaded",
			Detail: fmt.Sprintf("Tables %s are managed by iptables-legacy, which kapand cannot inspect. Make sure their INPUT chain allows the protected ports (%s).", strings.Join(strings.Fields(names), ", "), ports)})
	}
	return out
}

// Grants and meter contents are runtime state and are not compared.
func inspectTable(c *nftables.Conn, n *normalized) ([]string, error) {
	var diffs []string
	t := inetTable(n.table)

	if tb, err := c.ListTableOfFamily(n.table, nftables.TableFamilyINet); err != nil {
		return nil, fmt.Errorf("list table: %w", err)
	} else if tb.Flags != 0 {
		// A dormant table enforces nothing.
		diffs = append(diffs, fmt.Sprintf("table has flags %#x (dormant?)", tb.Flags))
	}

	chains, err := c.ListChainsOfTableFamily(nftables.TableFamilyINet)
	if err != nil {
		return nil, fmt.Errorf("list chains: %w", err)
	}
	byChain := map[string]*nftables.Chain{}
	for _, ch := range chains {
		if ch.Table == nil || ch.Table.Name != n.table {
			continue
		}
		switch ch.Name {
		case chainPre, chainInput, chainHost, chainGuard:
			byChain[ch.Name] = ch
		default:
			diffs = append(diffs, fmt.Sprintf("unexpected chain %s", ch.Name))
		}
	}
	if len(byChain) == 0 && len(diffs) == 0 {
		return []string{"all chains are missing"}, nil
	}
	for _, b := range []struct {
		name string
		hook *nftables.ChainHook
	}{{chainPre, nftables.ChainHookPrerouting}, {chainInput, nftables.ChainHookInput}} {
		ch := byChain[b.name]
		switch {
		case ch == nil:
			diffs = append(diffs, fmt.Sprintf("chain %s is missing", b.name))
		case ch.Hooknum == nil || *ch.Hooknum != *b.hook || ch.Priority == nil || *ch.Priority != chainPriority:
			diffs = append(diffs, fmt.Sprintf("chain %s is not on its hook at priority %d", b.name, chainPriority))
		case ch.Type != nftables.ChainTypeFilter || ch.Policy == nil || *ch.Policy != nftables.ChainPolicyAccept:
			diffs = append(diffs, fmt.Sprintf("chain %s is not a filter chain with policy accept", b.name))
		}
	}
	for _, name := range []string{chainHost, chainGuard} {
		if ch := byChain[name]; ch == nil {
			diffs = append(diffs, fmt.Sprintf("chain %s is missing", name))
		} else if ch.Hooknum != nil {
			diffs = append(diffs, fmt.Sprintf("chain %s should not be a base chain", name))
		}
	}

	sets, err := c.GetSets(t)
	if err != nil {
		return nil, fmt.Errorf("list sets: %w", err)
	}
	byName := map[string]*nftables.Set{}
	for _, s := range sets {
		byName[s.Name] = s
	}
	type want struct {
		name       string
		keyLen     uint32
		size       uint32
		timeout    bool
		defTimeout time.Duration
		dynamic    bool
		interval   bool
		elems      []nftables.SetElement
	}
	var prot, trusted []nftables.SetElement
	for _, p := range n.protected {
		prot = append(prot, nftables.SetElement{Key: portKey(p)})
	}
	for _, name := range n.trusted {
		trusted = append(trusted, nftables.SetElement{Key: ifNameKey(name)})
	}
	wants := []want{
		{name: setAllow4, keyLen: allow4KeyLen, size: maxGrants, timeout: true},
		{name: setAllow6, keyLen: allow6KeyLen, size: maxGrants, timeout: true},
		{name: setStatic4, keyLen: 4, interval: true, elems: nonNil(intervalSetElements(n.static4))},
		{name: setStatic6, keyLen: 16, interval: true, elems: nonNil(intervalSetElements(n.static6))},
		{name: setProtected, keyLen: portKeyLen, elems: nonNil(prot)},
		{name: setTrusted, keyLen: ifNameSize, elems: nonNil(trusted)},
		{name: setKnock4, keyLen: 4, size: meterSize, timeout: true, defTimeout: meterTimeout, dynamic: true},
		{name: setKnock6, keyLen: 16, size: meterSize, timeout: true, defTimeout: meterTimeout, dynamic: true},
	}
	for _, w := range wants {
		s, ok := byName[w.name]
		if !ok {
			diffs = append(diffs, fmt.Sprintf("set %s is missing", w.name))
			continue
		}
		delete(byName, w.name)
		if s.KeyType.Bytes != w.keyLen || s.Size != w.size || s.HasTimeout != w.timeout || s.Timeout != w.defTimeout ||
			s.Dynamic != w.dynamic || s.Interval != w.interval {
			diffs = append(diffs, fmt.Sprintf("set %s has the wrong type or flags", w.name))
			continue
		}
		if w.elems == nil {
			continue
		}
		got, err := c.GetSetElements(s)
		if err != nil {
			return nil, fmt.Errorf("read set %s: %w", w.name, err)
		}
		if !sameElements(got, w.elems) {
			diffs = append(diffs, fmt.Sprintf("set %s has different contents", w.name))
		}
	}
	for name := range byName {
		diffs = append(diffs, fmt.Sprintf("unexpected set %s", name))
	}

	ref := map[string]*nftables.Set{}
	for _, w := range wants {
		ref[w.name] = &nftables.Set{Name: w.name}
	}
	expected := map[string][]*nftables.Rule{
		chainPre:   preRules(),
		chainInput: inputRules(),
		chainHost:  hostRules(n, ref),
		chainGuard: guardRules(ref),
	}
	for _, name := range []string{chainPre, chainInput, chainHost, chainGuard} {
		ch := byChain[name]
		if ch == nil {
			continue
		}
		got, err := c.GetRules(t, ch)
		if err != nil {
			return nil, fmt.Errorf("read chain %s: %w", name, err)
		}
		diffs = append(diffs, compareRules(name, got, expected[name])...)
	}
	return diffs, nil
}

func compareRules(chain string, got, want []*nftables.Rule) []string {
	if len(got) != len(want) {
		return []string{fmt.Sprintf("chain %s has %d rules, expected %d", chain, len(got), len(want))}
	}
	for i := range got {
		gc, wc := ruleComment(got[i]), ruleComment(want[i])
		if !bytes.Equal(gc, wc) {
			return []string{fmt.Sprintf("chain %s rule %d differs (%q, expected %q)", chain, i+1, gc, wc)}
		}
		g, gerr := encodeExprs(got[i].Exprs)
		w, werr := encodeExprs(want[i].Exprs)
		if gerr != nil || werr != nil || !bytes.Equal(g, w) {
			return []string{fmt.Sprintf("chain %s rule %d (%q) has different expressions", chain, i+1, gc)}
		}
	}
	return nil
}

// encodeExprs serialises a rule body for comparison in the form the kernel reports it: without batch-local set IDs,
// and with 32-bit registers that start a 128-bit register written as the latter.
func encodeExprs(exprs []expr.Any) ([]byte, error) {
	var out []byte
	for _, e := range exprs {
		switch v := e.(type) {
		case *expr.Lookup:
			c := *v
			c.SetID, c.SourceRegister, c.DestRegister = 0, kernelReg(c.SourceRegister), kernelReg(c.DestRegister)
			e = &c
		case *expr.Dynset:
			c := *v
			c.SetID, c.SrcRegKey, c.SrcRegData = 0, kernelReg(c.SrcRegKey), kernelReg(c.SrcRegData)
			e = &c
		case *expr.Meta:
			c := *v
			c.Register = kernelReg(c.Register)
			e = &c
		case *expr.Payload:
			c := *v
			c.DestRegister, c.SourceRegister = kernelReg(c.DestRegister), kernelReg(c.SourceRegister)
			e = &c
		case *expr.Cmp:
			c := *v
			c.Register = kernelReg(c.Register)
			e = &c
		case *expr.Bitwise:
			c := *v
			c.SourceRegister, c.DestRegister = kernelReg(c.SourceRegister), kernelReg(c.DestRegister)
			e = &c
		case *expr.Ct:
			c := *v
			c.Register = kernelReg(c.Register)
			e = &c
		case *expr.Fib:
			c := *v
			c.Register = kernelReg(c.Register)
			e = &c
		}
		b, err := expr.Marshal(byte(nftables.TableFamilyINet), e)
		if err != nil {
			return nil, err
		}
		out = append(out, b...)
	}
	return out, nil
}

func kernelReg(r uint32) uint32 {
	if r >= unix.NFT_REG32_00 && (r-unix.NFT_REG32_00)%4 == 0 {
		return (r-unix.NFT_REG32_00)/4 + unix.NFT_REG_1
	}
	return r
}

func nonNil(e []nftables.SetElement) []nftables.SetElement {
	if e == nil {
		return []nftables.SetElement{}
	}
	return e
}

func ruleComment(r *nftables.Rule) []byte {
	s, _ := userdata.GetString(r.UserData, userdata.TypeComment)
	return []byte(s)
}

func sameElements(got, want []nftables.SetElement) bool {
	if len(got) != len(want) {
		return false
	}
	key := func(e nftables.SetElement) string {
		return fmt.Sprintf("%x/%t", e.Key, e.IntervalEnd)
	}
	g := make([]string, len(got))
	w := make([]string, len(want))
	for i := range got {
		g[i] = key(got[i])
	}
	for i := range want {
		w[i] = key(want[i])
	}
	slices.Sort(g)
	slices.Sort(w)
	return slices.Equal(g, w)
}

func flushesRuleset(script string) bool {
	for line := range strings.Lines(script) {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		for stmt := range strings.SplitSeq(line, ";") {
			if f := strings.Fields(stmt); len(f) == 2 && f[0] == "flush" && f[1] == "ruleset" {
				return true
			}
		}
	}
	return false
}

func systemdUnitState(unit string) (enabled, active string) {
	q := func(verb string) string {
		out, _ := exec.Command("systemctl", verb, unit).Output() // non-zero exit still prints the state.
		return strings.TrimSpace(string(out))
	}
	if _, err := exec.LookPath("systemctl"); err != nil {
		return "", ""
	}
	return q("is-enabled"), q("is-active")
}

func nftablesServiceFindings() []Finding {
	var flushing []string
	for _, p := range nftablesConfs {
		if b, err := os.ReadFile(p); err == nil && flushesRuleset(string(b)) {
			flushing = append(flushing, p)
		}
	}
	if len(flushing) == 0 {
		return nil
	}
	state := "the nftables service"
	if enabled, active := systemdUnitState("nftables.service"); enabled == "enabled" || active == "active" {
		state = fmt.Sprintf("nftables.service (%s, %s)", enabled, active)
	}
	return []Finding{{Severity: Warn, Title: "The nftables service wipes kapand's table",
		Detail: fmt.Sprintf("%s contains `flush ruleset`, so every start or reload of %s deletes kapand's table. kapand notices within seconds and reinstalls it, but protected ports are exposed during that gap. Replace `flush ruleset` with flushing or deleting only your own tables (e.g. `table inet filter` followed by `delete table inet filter`).",
			strings.Join(flushing, " and "), state)}}
}

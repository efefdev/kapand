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
	if readSysctl(procBridgeNF) == "1" && slices.ContainsFunc(ifaces, isBridgeName) {
		add(Info, "br_netfilter is active",
			"Bridged frames pass through kapand's chain but are only filtered when addressed to this host itself, so traffic between guests on a bridge is unaffected.")
	}
	return out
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

// Grants are runtime state and are not compared.
func inspectTable(c *nftables.Conn, n *normalized) ([]string, error) {
	var diffs []string
	t := inetTable(n.table)

	chains, err := c.ListChainsOfTableFamily(nftables.TableFamilyINet)
	if err != nil {
		return nil, fmt.Errorf("list chains: %w", err)
	}
	var pre, guard *nftables.Chain
	for _, ch := range chains {
		if ch.Table == nil || ch.Table.Name != n.table {
			continue
		}
		switch ch.Name {
		case chainPre:
			pre = ch
		case chainGuard:
			guard = ch
		default:
			diffs = append(diffs, fmt.Sprintf("unexpected chain %s", ch.Name))
		}
	}
	switch {
	case pre == nil:
		diffs = append(diffs, "chain pre is missing")
	case pre.Hooknum == nil || *pre.Hooknum != *nftables.ChainHookPrerouting || pre.Priority == nil || *pre.Priority != chainPriority:
		diffs = append(diffs, "chain pre is not on prerouting at priority -150")
	case pre.Type != nftables.ChainTypeFilter || pre.Policy == nil || *pre.Policy != nftables.ChainPolicyAccept:
		diffs = append(diffs, "chain pre is not a filter chain with policy accept")
	}
	if pre == nil && guard == nil && len(diffs) == 0 {
		return []string{"chains pre and guard are missing"}, nil
	}
	if guard == nil {
		diffs = append(diffs, "chain guard is missing")
	} else if guard.Hooknum != nil {
		diffs = append(diffs, "chain guard should not be a base chain")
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
		name     string
		keyLen   uint32
		size     uint32
		timeout  bool
		interval bool
		elems    []nftables.SetElement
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
	}
	for _, w := range wants {
		s, ok := byName[w.name]
		if !ok {
			diffs = append(diffs, fmt.Sprintf("set %s is missing", w.name))
			continue
		}
		delete(byName, w.name)
		if s.KeyType.Bytes != w.keyLen || s.Size != w.size || s.HasTimeout != w.timeout || s.Interval != w.interval {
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
	var ruleErr error
	check := func(ch *nftables.Chain, expected []*nftables.Rule) {
		if ch == nil || ruleErr != nil {
			return
		}
		got, err := c.GetRules(t, ch)
		if err != nil {
			ruleErr = fmt.Errorf("read chain %s: %w", ch.Name, err)
			return
		}
		if len(got) != len(expected) {
			diffs = append(diffs, fmt.Sprintf("chain %s has %d rules, expected %d", ch.Name, len(got), len(expected)))
			return
		}
		for i := range got {
			if !bytes.Equal(ruleComment(got[i]), ruleComment(expected[i])) {
				diffs = append(diffs, fmt.Sprintf("chain %s rule %d differs (%q, expected %q)", ch.Name, i+1, ruleComment(got[i]), ruleComment(expected[i])))
				return
			}
		}
		if ch.Name == chainPre {
			diffs = append(diffs, checkKnockRules(got, n)...)
		}
	}
	check(pre, preRules(n, ref))
	check(guard, guardRules(ref))
	if ruleErr != nil {
		return nil, ruleErr
	}
	return diffs, nil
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

func checkKnockRules(rules []*nftables.Rule, n *normalized) []string {
	var diffs []string
	for _, r := range rules[2:4] {
		var port []byte
		for _, e := range r.Exprs {
			switch e := e.(type) {
			case *expr.Cmp:
				if len(e.Data) == 2 {
					port = e.Data
				}
			case *expr.Limit:
				if e.Rate != uint64(n.rateLimit) || e.Unit != expr.LimitTimeSecond || e.Burst != 2*n.rateLimit {
					diffs = append(diffs, fmt.Sprintf("knock rate limit is %d/%ds burst %d, expected %d/s burst %d", e.Rate, e.Unit, e.Burst, n.rateLimit, 2*n.rateLimit))
				}
			case *expr.Log:
				if e.Group != n.logGroup {
					diffs = append(diffs, fmt.Sprintf("knocks are logged to NFLOG group %d, expected %d", e.Group, n.logGroup))
				}
			}
		}
		if !bytes.Equal(port, be16(n.spaPort)) {
			diffs = append(diffs, fmt.Sprintf("knock rule matches port %x, expected %d", port, n.spaPort))
		}
	}
	return diffs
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

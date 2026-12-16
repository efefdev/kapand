//go:build linux

package fw

import (
	"bytes"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

func testSets() map[string]*nftables.Set {
	sets := map[string]*nftables.Set{}
	for _, name := range []string{setAllow4, setAllow6, setStatic4, setStatic6, setProtected, setTrusted, setKnock4, setKnock6} {
		sets[name] = &nftables.Set{Name: name}
	}
	return sets
}

func findExpr[T expr.Any](exprs []expr.Any) (T, bool) {
	for _, e := range exprs {
		if v, ok := e.(T); ok {
			return v, true
		}
	}
	var zero T
	return zero, false
}

func TestHostRulesKnockLimits(t *testing.T) {
	s := validSpec()
	s.RateLimit, s.RateLimitPerSrc = 500, 5
	n, err := s.normalize()
	if err != nil {
		t.Fatal(err)
	}
	rules := hostRules(n, testSets())
	if len(rules) < 4 {
		t.Fatalf("%d host rules", len(rules))
	}
	for i, tc := range []struct {
		set  string
		mask bool
	}{{setKnock4, false}, {setKnock6, true}} {
		r := rules[i]
		ds, ok := findExpr[*expr.Dynset](r.Exprs)
		if !ok {
			t.Fatalf("rule %d has no dynset", i)
		}
		if ds.SetName != tc.set || ds.Operation != unix.NFT_DYNSET_OP_UPDATE || ds.SrcRegKey != reg1 || len(ds.Exprs) != 1 {
			t.Errorf("rule %d dynset = %+v", i, ds)
		}
		l, ok := ds.Exprs[0].(*expr.Limit)
		if !ok || !l.Over || l.Rate != 5 || l.Burst != 10 || l.Unit != expr.LimitTimeSecond || l.Type != expr.LimitTypePkts {
			t.Errorf("rule %d per-source limit = %+v", i, ds.Exprs[0])
		}
		if v, ok := r.Exprs[len(r.Exprs)-1].(*expr.Verdict); !ok || v.Kind != expr.VerdictDrop {
			t.Errorf("rule %d does not end in drop", i)
		}
		bw, hasMask := findExpr[*expr.Bitwise](r.Exprs)
		if hasMask != tc.mask || (hasMask && !bytes.Equal(bw.Mask, ipv6Prefix64)) {
			t.Errorf("rule %d mask = %v %+v", i, hasMask, bw)
		}
		var port bool
		for _, e := range r.Exprs {
			if c, ok := e.(*expr.Cmp); ok && bytes.Equal(c.Data, be16(62201)) {
				port = true
			}
		}
		if !port {
			t.Errorf("rule %d does not match the SPA port", i)
		}
	}
	l, ok := findExpr[*expr.Limit](rules[2].Exprs)
	if !ok || l.Over || l.Rate != 500 || l.Burst != 1000 {
		t.Errorf("global limit = %+v", l)
	}
	if lg, ok := findExpr[*expr.Log](rules[2].Exprs); !ok || lg.Group != 42 {
		t.Errorf("log = %+v", lg)
	}
	if v, ok := rules[3].Exprs[len(rules[3].Exprs)-1].(*expr.Verdict); !ok || v.Kind != expr.VerdictDrop {
		t.Error("knock drop rule missing")
	}
	if _, err := encodeExprs(rules[0].Exprs); err != nil {
		t.Errorf("per-source rule does not encode: %v", err)
	}
}

func TestBaseChainsSendLocalTypesToHost(t *testing.T) {
	est := preRules()[0]
	bw, _ := findExpr[*expr.Bitwise](est.Exprs)
	if bw == nil || !bytes.Equal(bw.Mask, binaryutil.NativeEndian.PutUint32(expr.CtStateBitESTABLISHED)) {
		t.Errorf("established rule mask = %+v; RELATED must not be accepted up front", bw)
	}
	for name, rules := range map[string][]*nftables.Rule{"pre": preRules(), "input": inputRules()} {
		c, ok := findExpr[*expr.Cmp](rules[1].Exprs)
		want := expr.CmpOpEq
		if name == "input" {
			want = expr.CmpOpNeq
		}
		if !ok || c.Op != want || !bytes.Equal(c.Data, rtnUnicast) {
			t.Errorf("%s: route type test = %+v", name, c)
		}
		if v, ok := rules[2].Exprs[0].(*expr.Verdict); !ok || v.Kind != expr.VerdictGoto || v.Chain != chainHost {
			t.Errorf("%s: last rule does not go to %s", name, chainHost)
		}
	}
}

func TestEncodeExprsIgnoresSetIDs(t *testing.T) {
	a, _ := encodeExprs([]expr.Any{&expr.Lookup{SourceRegister: reg1, SetName: "x", SetID: 1}})
	b, _ := encodeExprs([]expr.Any{&expr.Lookup{SourceRegister: reg1, SetName: "x", SetID: 9}})
	c, _ := encodeExprs([]expr.Any{&expr.Lookup{SourceRegister: reg1, SetName: "y", SetID: 1}})
	if !bytes.Equal(a, b) || bytes.Equal(a, c) {
		t.Error("encodeExprs must ignore set IDs and nothing else")
	}
}

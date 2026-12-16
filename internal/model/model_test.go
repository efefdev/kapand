package model

import "testing"

func TestPortLabel(t *testing.T) {
	ssh := PortSpec{Proto: TCP, Port: 22}
	web := PortSpec{Proto: TCP, Port: 443}
	st := Status{ProtectedNames: map[string]string{"tcp/22": "ssh", "tcp/443": ""}}
	if got := st.PortLabel(ssh); got != "tcp/22 (ssh)" {
		t.Errorf("labelled = %q", got)
	}
	if got := st.PortLabel(web); got != "tcp/443" {
		t.Errorf("empty label = %q", got)
	}
	if got := (Status{}).PortLabel(ssh); got != "tcp/22" {
		t.Errorf("nil map = %q", got)
	}
}

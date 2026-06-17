package firewall

import (
	"testing"
)

func newTestFirewall() (*FirewallManager, *mockEngine) {
	mock := NewMockEngine()
	fw := NewTestableFirewallManager("mytable", "mychain", mock)
	return fw, mock
}

func TestNewFirewallManager(t *testing.T) {
	fw := NewFirewallManager("test", "test")
	if fw.tableName != "test" || fw.chainName != "test" {
		t.Error("FirewallManager not initialized")
	}
}

func TestNewTestableFirewallManager(t *testing.T) {
	mock := NewMockEngine()
	fw := NewTestableFirewallManager("test", "test", mock)
	if fw.tableName != "test" || fw.chainName != "test" {
		t.Error("FirewallManager not initialized")
	}
	if fw.nft != mock {
		t.Error("expected mock engine")
	}
}

func TestInit(t *testing.T) {
	fw, mock := newTestFirewall()
	err := fw.Init()
	if err != nil {
		t.Fatalf("Init failed: %v", err)
	}
	if len(mock.GetCommands()) != 2 {
		t.Fatalf("expected 2 commands, got %d", len(mock.GetCommands()))
	}
}

func TestEnableRule(t *testing.T) {
	fw, _ := newTestFirewall()
	err := fw.EnableRule(1, "192.168.1.10", "1234", "10.0.0.5", "80", "tcp")
	if err != nil {
		t.Fatalf("EnableRule failed: %v", err)
	}
	_, exists := fw.ruleMap[1]
	if !exists {
		t.Error("rule not found in ruleMap")
	}
}

func TestDisableRule(t *testing.T) {
	fw, mock := newTestFirewall()
	fw.EnableRule(1, "192.168.1.10", "1234", "10.0.0.5", "80", "tcp")
	err := fw.DisableRule(1)
	if err != nil {
		t.Fatalf("DisableRule failed: %v", err)
	}
	_, exists := fw.ruleMap[1]
	if exists {
		t.Error("rule still in ruleMap")
	}
	// Only 1 mock command: EnableRule(add). DisableRule uses findRuleHandle
	// (exec.Command, not mock) and skips delete when handle is unresolved.
	if len(mock.GetCommands()) != 1 {
		t.Errorf("expected 1 command, got %d", len(mock.GetCommands()))
	}
}

func TestDisableRuleNotFound(t *testing.T) {
	fw, _ := newTestFirewall()
	err := fw.DisableRule(999)
	if err == nil {
		t.Error("expected error for non-existent rule")
	}
}

func TestRebuildAll(t *testing.T) {
	fw, _ := newTestFirewall()
	rules := []FirewallRule{
		{ID: 1, SourceIP: "192.168.1.10", SourcePort: "1234", DestIP: "10.0.0.5", DestPort: "80", Protocol: "tcp", Enabled: true},
		{ID: 2, SourceIP: "192.168.1.20", SourcePort: "5678", DestIP: "10.0.0.10", DestPort: "443", Protocol: "tcp", Enabled: false},
	}
	err := fw.RebuildAll(rules)
	if err != nil {
		t.Fatalf("RebuildAll failed: %v", err)
	}
	_, exists := fw.ruleMap[1]
	if !exists {
		t.Error("enabled rule should exist")
	}
	_, exists = fw.ruleMap[2]
	if exists {
		t.Error("disabled rule should not exist")
	}
}

func TestBuildNFTLine(t *testing.T) {
	tests := []struct {
		srcIP, srcPort, dstIP, dstPort, proto, exp string
	}{
		{"192.168.1.10", "1234", "10.0.0.5", "80", "tcp", "ip saddr 192.168.1.10 tcp sport 1234 ip daddr 10.0.0.5 tcp dport 80 accept"},
		{"*", "*", "*", "80", "tcp", "tcp dport 80 accept"},
		{"192.168.1.10", "*", "*", "*", "*", "ip saddr 192.168.1.10 accept"},
		{"*", "*", "*", "*", "*", "accept"},
	}
	for i, tc := range tests {
		got := buildNFTLine(tc.srcIP, tc.srcPort, tc.dstIP, tc.dstPort, tc.proto)
		if got != tc.exp {
			t.Errorf("case %d: expected %q, got %q", i, tc.exp, got)
		}
	}
}
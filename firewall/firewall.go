package firewall

import (
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"sync"
)

type FirewallRule struct {
	ID         int    `json:"id"`
	SourceIP   string `json:"source_ip"`
	SourcePort string `json:"source_port"`
	DestIP     string `json:"dest_ip"`
	DestPort   string `json:"dest_port"`
	Protocol   string `json:"protocol"`
	Enabled    bool   `json:"enabled"`
}

// NFTEngine abstracts away nft CLI calls.
type NFTEngine interface {
	Run(cmd string) error
}

// realEngine is the default nft engine.
type realEngine struct{}

func (realEngine) Run(cmd string) error {
	parts := strings.Fields(cmd)
	if len(parts) == 0 {
		return nil
	}
	out, err := exec.Command("nft", parts...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft %s: %v (output: %s)", cmd, err, string(out))
	}
	return nil
}

// mockEngine collects commands for inspection.
type mockEngine struct {
	commands []string
	err      error
}

func NewMockEngine() *mockEngine {
	return &mockEngine{commands: make([]string, 0)}
}

func (m *mockEngine) Run(cmd string) error {
	m.commands = append(m.commands, cmd)
	return m.err
}

func (m *mockEngine) SetError(err error) {
	m.err = err
}

func (m *mockEngine) GetCommands() []string {
	return m.commands
}

var _ NFTEngine = (*realEngine)(nil)
var _ NFTEngine = (*mockEngine)(nil)

type FirewallManager struct {
	mu        sync.Mutex
	tableName string
	chainName string
	ruleMap   map[int]string
	handleMap map[int]uint64
	nft       NFTEngine
}

func NewFirewallManager(tableName, chainName string) *FirewallManager {
	return &FirewallManager{
		tableName: tableName,
		chainName: chainName,
		ruleMap:   make(map[int]string),
		handleMap: make(map[int]uint64),
		nft:       realEngine{},
	}
}

// NewTestableFirewallManager creates a manager with a custom nft engine.
func NewTestableFirewallManager(tableName, chainName string, engine NFTEngine) *FirewallManager {
	return &FirewallManager{
		tableName: tableName,
		chainName: chainName,
		ruleMap:   make(map[int]string),
		handleMap: make(map[int]uint64),
		nft:       engine,
	}
}

func (fm *FirewallManager) Init() error {
	policyStr := strings.Join([]string{"add", "table", "ip", fm.tableName}, " ")
	if err := fm.nft.Run(policyStr); err != nil {
		return fmt.Errorf("create table %s: %w", fm.tableName, err)
	}

	chainStr := fmt.Sprintf("add chain ip %s %s { type filter hook forward priority 0; policy accept; }", fm.tableName, fm.chainName)
	if err := fm.nft.Run(chainStr); err != nil {
		return fmt.Errorf("create chain %s: %w", fm.chainName, err)
	}

	return nil
}

func (fm *FirewallManager) EnableRule(id int, srcIP, srcPort, dstIP, dstPort, proto string) error {
	fm.mu.Lock()
	defer fm.mu.Unlock()

	nftRule := buildNFTLine(srcIP, srcPort, dstIP, dstPort, proto)
	cmdStr := fmt.Sprintf("add rule ip %s %s %s", fm.tableName, fm.chainName, nftRule)
	if err := fm.nft.Run(cmdStr); err != nil {
		return err
	}

	if handle, err := fm.findRuleHandle(nftRule); err == nil && handle > 0 {
		fm.handleMap[id] = handle
	}
	fm.ruleMap[id] = nftRule
	return nil
}

func (fm *FirewallManager) DisableRule(id int) error {
	fm.mu.Lock()
	defer fm.mu.Unlock()

	nftRule, exists := fm.ruleMap[id]
	if !exists {
		return fmt.Errorf("rule %d not found in map", id)
	}

	var handle uint64
	if h, ok := fm.handleMap[id]; ok && h > 0 {
		handle = h
	} else if h, err := fm.findRuleHandle(nftRule); err == nil && h > 0 {
		handle = h
	}

	if handle > 0 {
		cmdStr := fmt.Sprintf("delete rule ip %s %s handle %d", fm.tableName, fm.chainName, handle)
		if err := fm.nft.Run(cmdStr); err != nil {
			return err
		}
	}

	delete(fm.ruleMap, id)
	delete(fm.handleMap, id)
	return nil
}

func (fm *FirewallManager) RebuildAll(rules []FirewallRule) error {
	fm.mu.Lock()
	defer fm.mu.Unlock()

	deleteCmd := fmt.Sprintf("delete table ip %s", fm.tableName)
	if err := fm.nft.Run(deleteCmd); err != nil {
		return fmt.Errorf("delete table: %w", err)
	}

	policyStr := fmt.Sprintf("add table ip %s", fm.tableName)
	if err := fm.nft.Run(policyStr); err != nil {
		return fmt.Errorf("recreate table: %w", err)
	}

	chainStr := fmt.Sprintf("add chain ip %s %s { type filter hook forward priority 0; policy accept; }", fm.tableName, fm.chainName)
	if err := fm.nft.Run(chainStr); err != nil {
		return fmt.Errorf("recreate chain: %w", err)
	}

	fm.ruleMap = make(map[int]string)
	fm.handleMap = make(map[int]uint64)

	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		nftRule := buildNFTLine(r.SourceIP, r.SourcePort, r.DestIP, r.DestPort, r.Protocol)
		cmdStr := fmt.Sprintf("add rule ip %s %s %s", fm.tableName, fm.chainName, nftRule)
		if err := fm.nft.Run(cmdStr); err != nil {
			return fmt.Errorf("add rule %d: %w", r.ID, err)
		}
		fm.ruleMap[r.ID] = nftRule
	}

	if raw, err := fm.nftListChain(); err == nil {
		prefix := "# handle "
		lines := strings.Split(raw, "\n")
		for id, nftRule := range fm.ruleMap {
			for _, line := range lines {
				if strings.Contains(line, nftRule) {
					idx := strings.Index(line, prefix)
					if idx >= 0 {
						handleStr := strings.TrimSpace(line[idx+len(prefix):])
						if h, err := strconv.ParseUint(handleStr, 10, 64); err == nil {
							fm.handleMap[id] = h
						}
					}
					break
				}
			}
		}
	}

	return nil
}

func (fm *FirewallManager) RebuildRule(id int) error {
	fm.mu.Lock()
	defer fm.mu.Unlock()

	handle, exists := fm.handleMap[id]
	if !exists {
		return fmt.Errorf("rule %d handle not found", id)
	}
	nftRule, exists := fm.ruleMap[id]
	if !exists {
		return fmt.Errorf("rule %d not found", id)
	}

	deleteCmd := fmt.Sprintf("delete rule ip %s %s handle %d", fm.tableName, fm.chainName, handle)
	if err := fm.nft.Run(deleteCmd); err != nil {
		return fmt.Errorf("delete old rule: %w", err)
	}

	addCmd := fmt.Sprintf("add rule ip %s %s %s", fm.tableName, fm.chainName, nftRule)
	if err := fm.nft.Run(addCmd); err != nil {
		return fmt.Errorf("add new rule: %w", err)
	}

	newHandle, err := fm.findRuleHandle(nftRule)
	if err == nil {
		fm.handleMap[id] = newHandle
	}

	return nil
}

func (fm *FirewallManager) findRuleHandle(nftRule string) (uint64, error) {
	out, err := exec.Command("nft", "-a", "list", "chain", "ip", fm.tableName, fm.chainName).CombinedOutput()
	if err != nil {
		return 0, fmt.Errorf("list chain: %w", err)
	}
	lines := strings.Split(string(out), "\n")
	prefix := "# handle "
	for _, line := range lines {
		if strings.Contains(line, nftRule) {
			idx := strings.Index(line, prefix)
			if idx < 0 {
				return 0, fmt.Errorf("handle marker not found")
			}
			handleStr := strings.TrimSpace(line[idx+len(prefix):])
			if h, err := strconv.ParseUint(handleStr, 10, 64); err == nil {
				return h, nil
			}
			return 0, fmt.Errorf("parse handle: %s", handleStr)
		}
	}
	return 0, fmt.Errorf("handle not found for rule: %s", nftRule)
}

// nftListChain runs "nft -a list chain" and returns output (used by handle parsing).
func (fm *FirewallManager) nftListChain() (string, error) {
	out, err := exec.Command("nft", "-a", "list", "chain", "ip", fm.tableName, fm.chainName).CombinedOutput()
	return string(out), err
}

func buildNFTLine(srcIP, srcPort, dstIP, dstPort, proto string) string {
	var parts []string

	if srcIP != "*" && srcIP != "" {
		parts = append(parts, fmt.Sprintf("ip saddr %s", srcIP))
	}
	if srcPort != "*" && srcPort != "" {
		parts = append(parts, fmt.Sprintf("%s sport %s", proto, srcPort))
	}
	if dstIP != "*" && dstIP != "" {
		parts = append(parts, fmt.Sprintf("ip daddr %s", dstIP))
	}
	if dstPort != "*" && dstPort != "" {
		parts = append(parts, fmt.Sprintf("%s dport %s", proto, dstPort))
	}

	parts = append(parts, "accept")
	return strings.Join(parts, " ")
}

func runNFTCmd(cmdStr string) error {
	parts := strings.Fields(cmdStr)
	if len(parts) == 0 {
		return nil
	}

	out, err := exec.Command("nft", parts...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft %s: %v (output: %s)", cmdStr, err, string(out))
	}

	return nil
}

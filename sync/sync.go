package sync

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/vladimir/nftserver/config"
	"github.com/vladimir/nftserver/database"
)

type Syncer struct {
	cfg *config.Config
	db  *database.Database
}

func NewSyncer(cfg *config.Config, db *database.Database) *Syncer {
	return &Syncer{
		cfg: cfg,
		db:  db,
	}
}

func (s *Syncer) SyncToNode(nodeName string) error {
	node, err := s.findNode(nodeName)
	if err != nil {
		return fmt.Errorf("find node: %w", err)
	}

	rules, err := s.db.GetAllRules()
	if err != nil {
		return fmt.Errorf("get rules: %w", err)
	}

	payload, err := json.Marshal(rules)
	if err != nil {
		return fmt.Errorf("marshal rules: %w", err)
	}

	url := fmt.Sprintf("%s/api/sync/%s", strings.TrimRight(node.Host, "/"), nodeName)
	req, err := http.NewRequest("POST", url, strings.NewReader(string(payload)))
	if err != nil {
		return fmt.Errorf("create request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", fmt.Sprintf("Bearer %s", node.APIToken))

	client := &http.Client{}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("send request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("node returned status %d: %s", resp.StatusCode, string(body))
	}

	return nil
}

func (s *Syncer) SyncFromNode(nodeName string, rules []database.FirewallRule) error {
	for _, rule := range rules {
		_, err := s.db.CreateRule(rule.SourceIP, rule.SourcePort, rule.DestIP, rule.DestPort, rule.Protocol)
		if err != nil {
			return fmt.Errorf("create rule from sync: %w", err)
		}
	}

	return nil
}

func (s *Syncer) findNode(name string) (*config.Node, error) {
	for i := range s.cfg.Nodes {
		if s.cfg.Nodes[i].Name == name {
			return &s.cfg.Nodes[i], nil
		}
	}
	return nil, fmt.Errorf("node %s not found", name)
}

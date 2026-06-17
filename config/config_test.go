package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadConfig(t *testing.T) {
	cfg := `{
  "server": {"host": "0.0.0.0", "port": 8080},
  "database": "/tmp/rules.db",
  "api_token": "secret",
  "nodes": [{"name": "n1", "host": "http://localhost:8080", "api_token": "s1"}],
  "table_name": "test",
  "chain_name": "fwd"
}`
	dir := t.TempDir()
	p := filepath.Join(dir, "c.json")
	os.WriteFile(p, []byte(cfg), 0644)
	out, err := LoadConfig(p)
	if err != nil {
		t.Fatalf("LoadConfig failed: %v", err)
	}
	if out.Server.Host != "0.0.0.0" || out.Server.Port != 8080 {
		t.Errorf("unexpected server: %+v", out.Server)
	}
	if out.APIToken != "secret" {
		t.Errorf("expected secret, got %s", out.APIToken)
	}
	if len(out.Nodes) != 1 || out.Nodes[0].Name != "n1" {
		t.Errorf("nodes: %+v", out.Nodes)
	}
}

func TestLoadConfig_MissingFile(t *testing.T) {
	_, err := LoadConfig("/no/such/file.json")
	if err == nil {
		t.Error("expected error")
	}
}

func TestLoadConfig_InvalidJSON(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "c.json")
	os.WriteFile(p, []byte("{bad"), 0644)
	_, err := LoadConfig(p)
	if err == nil {
		t.Error("expected error")
	}
}
package database

import (
	"os"
	"path/filepath"
	"testing"
)

func newTestDB(t *testing.T) *Database {
	t.Helper()
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "test.db")
	db, err := NewDatabase(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		db.Close()
		os.Remove(dbPath)
	})
	return db
}

func TestNewDatabase(t *testing.T) {
	db := newTestDB(t)
	if db == nil {
		t.Fatal("expected database to be created")
	}
}

func TestCreateRule(t *testing.T) {
	db := newTestDB(t)
	id, err := db.CreateRule("192.168.1.10", "80", "10.0.0.5", "443", "tcp")
	if err != nil {
		t.Fatalf("CreateRule failed: %v", err)
	}
	if id == 0 {
		t.Fatal("expected non-zero ID")
	}
}

func TestGetRuleByID(t *testing.T) {
	db := newTestDB(t)
	db.CreateRule("192.168.1.10", "80", "10.0.0.5", "443", "tcp")
	rule, err := db.GetRuleByID(1)
	if err != nil {
		t.Fatalf("GetRuleByID failed: %v", err)
	}
	if rule.SourceIP != "192.168.1.10" {
		t.Errorf("unexpected SourceIP: %s", rule.SourceIP)
	}
	if !rule.Enabled {
		t.Error("rule should be enabled by default")
	}
}

func TestGetRuleByIDNotFound(t *testing.T) {
	db := newTestDB(t)
	_, err := db.GetRuleByID(999)
	if err == nil {
		t.Error("expected error for non-existent rule")
	}
}

func TestGetAllRules(t *testing.T) {
	db := newTestDB(t)
	db.CreateRule("192.168.1.10", "80", "10.0.0.5", "443", "tcp")
	db.CreateRule("192.168.1.20", "22", "10.0.0.10", "80", "udp")
	rules, err := db.GetAllRules()
	if err != nil {
		t.Fatalf("GetAllRules failed: %v", err)
	}
	if len(rules) != 2 {
		t.Fatalf("expected 2 rules, got %d", len(rules))
	}
}

func TestUpdateRule(t *testing.T) {
	db := newTestDB(t)
	db.CreateRule("192.168.1.10", "80", "10.0.0.5", "443", "tcp")
	err := db.UpdateRule(1, "10.0.0.1", "1024", "172.16.0.1", "8080", "udp")
	if err != nil {
		t.Fatalf("UpdateRule failed: %v", err)
	}
	rule, err := db.GetRuleByID(1)
	if err != nil {
		t.Fatal(err)
	}
	if rule.SourceIP != "10.0.0.1" {
		t.Errorf("expected SourceIP='10.0.0.1', got '%s'", rule.SourceIP)
	}
}

func TestDeleteRule(t *testing.T) {
	db := newTestDB(t)
	db.CreateRule("192.168.1.10", "80", "10.0.0.5", "443", "tcp")
	err := db.DeleteRule(1)
	if err != nil {
		t.Fatalf("DeleteRule failed: %v", err)
	}
	_, err = db.GetRuleByID(1)
	if err == nil {
		t.Error("expected error after delete")
	}
}

func TestToggleRule(t *testing.T) {
	db := newTestDB(t)
	db.CreateRule("192.168.1.10", "80", "10.0.0.5", "443", "tcp")
	err := db.ToggleRule(1, false)
	if err != nil {
		t.Fatalf("ToggleRule failed: %v", err)
	}
	rule, err := db.GetRuleByID(1)
	if err != nil {
		t.Fatal(err)
	}
	if rule.Enabled {
		t.Error("rule should be disabled")
	}
	db.ToggleRule(1, true)
	rule, err = db.GetRuleByID(1)
	if err != nil {
		t.Fatal(err)
	}
	if !rule.Enabled {
		t.Error("rule should be enabled")
	}
}

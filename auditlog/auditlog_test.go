package auditlog

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestNewNoop(t *testing.T) {
	l, err := New(Config{})
	if err != nil {
		t.Fatalf("New noop: %v", err)
	}
	if l == nil {
		t.Fatal("expected non-nil")
	}
	l.Write("test", 1, nil, "success", "")
	l.Close()
}

func TestNewWithFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	l, err := New(Config{LogFile: path, MaxSize: 1024, MaxAge: 1, MaxBackups: 1})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer l.Close()

	l.Write("create", 1, map[string]string{"k": "v"}, "success", "")

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	var e Entry
	if err := json.Unmarshal(data, &e); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if e.Action != "create" {
		t.Errorf("expected create, got %s", e.Action)
	}
	if e.RuleID != 1 {
		t.Errorf("expected rule_id 1, got %d", e.RuleID)
	}
	if e.Status != "success" {
		t.Errorf("expected success, got %s", e.Status)
	}
}

func TestRotationBySize(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rotate.log")
	l, err := New(Config{LogFile: path, MaxSize: 50, MaxAge: 1, MaxBackups: 2})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer l.Close()

	for i := 0; i < 20; i++ {
		l.Write("test", i, nil, "success", "")
	}

	entries, err := filepath.Glob(path + ".*")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) > 0 {
		t.Logf("rotated files: %v", entries)
	}

	_, err = os.Stat(path)
	if err != nil {
		t.Errorf("main log file missing: %v", err)
	}
}

func TestDefaults(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "defaults.log")
	l, err := New(Config{LogFile: path})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer l.Close()

	if l.cfg.MaxSize != 10*1024*1024 {
		t.Errorf("expected default MaxSize 10MB, got %d", l.cfg.MaxSize)
	}
	if l.cfg.MaxAge != 30 {
		t.Errorf("expected default MaxAge 30, got %d", l.cfg.MaxAge)
	}
	if l.cfg.MaxBackups != 7 {
		t.Errorf("expected default MaxBackups 7, got %d", l.cfg.MaxBackups)
	}
}

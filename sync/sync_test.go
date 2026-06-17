package sync

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/vladimir/nftserver/config"
	"github.com/vladimir/nftserver/database"
)

func newTestSyncServer(handler http.HandlerFunc) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/sync/", handler)
	return mux
}

func TestSyncToNode(t *testing.T) {
	var received []database.FirewallRule
	var gotAuth bool
	mux := newTestSyncServer(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization") == "Bearer remotetoken"
		json.NewDecoder(r.Body).Decode(&received)
		w.WriteHeader(http.StatusOK)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cfg := &config.Config{
		Nodes: []config.Node{{Name: "node1", Host: srv.URL, APIToken: "remotetoken"}},
	}

	dir := t.TempDir()
	dbPath := filepath.Join(dir, "test.db")
	db, err := database.NewDatabase(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		db.Close()
		os.Remove(dbPath)
	}()

	s := NewSyncer(cfg, db)
	err = s.SyncToNode("node1")
	if err != nil {
		t.Fatalf("SyncToNode failed: %v", err)
	}
	if !gotAuth {
		t.Error("expected auth header")
	}
}

func TestSyncToNode_NodeNotFound(t *testing.T) {
	cfg := &config.Config{}
	s := NewSyncer(cfg, nil)
	err := s.SyncToNode("nonexistent")
	if err == nil {
		t.Error("expected error for unknown node")
	}
}

func TestSyncFromNode(t *testing.T) {
	cfg := &config.Config{}
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "test.db")
	db, err := database.NewDatabase(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		db.Close()
		os.Remove(dbPath)
	}()

	s := NewSyncer(cfg, db)
	rules := []database.FirewallRule{
		{ID: 0, SourceIP: "1.1.1.1", SourcePort: "*", DestIP: "2.2.2.2", DestPort: "80", Protocol: "tcp", Enabled: true},
		{ID: 0, SourceIP: "3.3.3.3", SourcePort: "*", DestIP: "4.4.4.4", DestPort: "443", Protocol: "udp", Enabled: true},
	}
	err = s.SyncFromNode("node1", rules)
	if err != nil {
		t.Fatalf("SyncFromNode failed: %v", err)
	}
	all, err := db.GetAllRules()
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 {
		t.Errorf("expected 2 rules, got %d", len(all))
	}
}
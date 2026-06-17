package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/vladimir/nftserver/auditlog"
	"github.com/vladimir/nftserver/auth"
	"github.com/vladimir/nftserver/config"
	"github.com/vladimir/nftserver/database"
	"github.com/vladimir/nftserver/firewall"
)

func setupTestServer(t *testing.T) (*httptest.Server, *database.Database) {
	t.Helper()

	dir := t.TempDir()
	dbPath := filepath.Join(dir, "test.db")

	mock := firewall.NewMockEngine()
	fw := firewall.NewTestableFirewallManager("test_table", "test_chain", mock)

	cfg := &config.Config{
		Server:    config.ServerConfig{},
		Database:  dbPath,
		APIToken:  "secret_token",
		TableName: "test_table",
		ChainName: "test_chain",
	}

	db, err := database.NewDatabase(dbPath)
	if err != nil {
		t.Fatalf("failed to create database: %v", err)
	}

	authMid := auth.NewMiddleware(cfg.APIToken)
	noopAudit, _ := auditlog.New(auditlog.Config{})
	router := NewServer(cfg, db, fw, authMid, noopAudit)

	srv := httptest.NewServer(router)

	t.Cleanup(func() {
		srv.Close()
		db.Close()
		os.Remove(dbPath)
	})

	return srv, db
}

func doRequest(t *testing.T, server *httptest.Server, method, path string, body interface{}) *http.Response {
	t.Helper()

	var req *http.Request
	if body != nil {
		buf := bytes.NewBuffer(nil)
		if err := json.NewEncoder(buf).Encode(body); err != nil {
			t.Fatalf("encode body: %v", err)
		}
		req, _ = http.NewRequest(method, server.URL+path, buf)
		req.Header.Set("Content-Type", "application/json")
	} else {
		req, _ = http.NewRequest(method, server.URL+path, nil)
	}

	req.Header.Set("Authorization", "Bearer secret_token")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	return resp
}

func TestCreateRule(t *testing.T) {
	server, _ := setupTestServer(t)

	body := map[string]interface{}{
		"source_ip":   "192.168.1.1",
		"source_port": "8080",
		"dest_ip":     "10.0.0.1",
		"dest_port":   "443",
		"protocol":    "tcp",
		"enabled":     true,
	}

	resp := doRequest(t, server, "POST", "/api/rules", body)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated {
		t.Errorf("expected 201, got %d", resp.StatusCode)
	}
}

func TestCreateRule_NoAuth(t *testing.T) {
	server, _ := setupTestServer(t)

	body := map[string]interface{}{
		"source_ip":   "192.168.1.1",
		"source_port": "8080",
		"dest_ip":     "10.0.0.1",
		"dest_port":   "443",
		"protocol":    "tcp",
		"enabled":     true,
	}

	buf := bytes.NewBuffer(nil)
	json.NewEncoder(buf).Encode(body)
	req, _ := http.NewRequest("POST", server.URL+"/api/rules", buf)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d", resp.StatusCode)
	}
}

func TestGetRules_Empty(t *testing.T) {
	server, _ := setupTestServer(t)

	resp := doRequest(t, server, "GET", "/api/rules", nil)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}
}

func TestCreateAndGetRule(t *testing.T) {
	server, _ := setupTestServer(t)

	body := map[string]interface{}{
		"source_ip":   "192.168.1.1",
		"source_port": "8080",
		"dest_ip":     "10.0.0.1",
		"dest_port":   "443",
		"protocol":    "tcp",
		"enabled":     true,
	}

	resp := doRequest(t, server, "POST", "/api/rules", body)
	defer resp.Body.Close()

	io.ReadAll(resp.Body)

	resp = doRequest(t, server, "GET", "/api/rules/1", nil)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}

	var rule map[string]interface{}
	respBody, _ := io.ReadAll(resp.Body)
	json.Unmarshal(respBody, &rule)

	if rule["source_ip"] != body["source_ip"] {
		t.Errorf("expected source_ip %v, got %v", body["source_ip"], rule["source_ip"])
	}
}

func TestGetRule_NotFound(t *testing.T) {
	server, _ := setupTestServer(t)

	resp := doRequest(t, server, "GET", "/api/rules/999", nil)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("expected 404, got %d", resp.StatusCode)
	}
}

func TestUpdateRule(t *testing.T) {
	server, _ := setupTestServer(t)

	body := map[string]interface{}{
		"source_ip":   "192.168.1.1",
		"source_port": "8080",
		"dest_ip":     "10.0.0.1",
		"dest_port":   "443",
		"protocol":    "tcp",
		"enabled":     true,
	}

	resp := doRequest(t, server, "POST", "/api/rules", body)
	defer resp.Body.Close()

	updateBody := map[string]interface{}{
		"source_ip":   "10.0.0.50",
		"source_port": "9090",
		"dest_ip":     "10.0.0.2",
		"dest_port":   "80",
		"protocol":    "udp",
	}

	resp = doRequest(t, server, "PUT", "/api/rules/1", updateBody)
	defer resp.Body.Close()

	resp = doRequest(t, server, "GET", "/api/rules/1", nil)
	defer resp.Body.Close()

	var rule map[string]interface{}
	respBody, _ := io.ReadAll(resp.Body)
	json.Unmarshal(respBody, &rule)

	if rule["source_ip"] != "10.0.0.50" {
		t.Errorf("expected source_ip 10.0.0.50, got %v", rule["source_ip"])
	}
}

func TestDeleteRule(t *testing.T) {
	server, _ := setupTestServer(t)

	body := map[string]interface{}{
		"source_ip":   "192.168.1.1",
		"source_port": "8080",
		"dest_ip":     "10.0.0.1",
		"dest_port":   "443",
		"protocol":    "tcp",
		"enabled":     true,
	}

	resp := doRequest(t, server, "POST", "/api/rules", body)
	defer resp.Body.Close()

	resp = doRequest(t, server, "DELETE", "/api/rules/1", nil)
	defer resp.Body.Close()

	resp = doRequest(t, server, "GET", "/api/rules/1", nil)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("expected 404 after delete, got %d", resp.StatusCode)
	}
}

func TestToggleRule(t *testing.T) {
	server, _ := setupTestServer(t)

	body := map[string]interface{}{
		"source_ip":   "192.168.1.1",
		"source_port": "8080",
		"dest_ip":     "10.0.0.1",
		"dest_port":   "443",
		"protocol":    "tcp",
		"enabled":     true,
	}

	resp := doRequest(t, server, "POST", "/api/rules", body)
	defer resp.Body.Close()

	toggleBody := map[string]interface{}{
		"enabled": false,
	}

	resp = doRequest(t, server, "POST", "/api/rules/1/toggle", toggleBody)
	defer resp.Body.Close()

	resp = doRequest(t, server, "GET", "/api/rules/1", nil)
	defer resp.Body.Close()

	var rule map[string]interface{}
	respBody, _ := io.ReadAll(resp.Body)
	json.Unmarshal(respBody, &rule)

	enabledVal, ok := rule["enabled"]
	if !ok || enabledVal != false {
		t.Errorf("expected enabled false, got %v", enabledVal)
	}
}

func TestSyncEndpoint(t *testing.T) {
	server, _ := setupTestServer(t)

	body := map[string]interface{}{
		"source_ip":   "192.168.1.1",
		"source_port": "8080",
		"dest_ip":     "10.0.0.1",
		"dest_port":   "443",
		"protocol":    "tcp",
		"enabled":     true,
	}

	resp := doRequest(t, server, "POST", "/api/rules", body)
	defer resp.Body.Close()

	resp = doRequest(t, server, "GET", "/api/sync/node1", nil)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}

	var result []interface{}
	respBody, _ := io.ReadAll(resp.Body)
	json.Unmarshal(respBody, &result)

	if len(result) != 1 {
		t.Errorf("expected 1 rule in sync response, got %d", len(result))
	}
}

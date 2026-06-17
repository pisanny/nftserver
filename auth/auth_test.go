package auth

import (
	"net/http"
	"github.com/julienschmidt/httprouter"
	"net/http/httptest"
	"testing"
)

func TestProtect_WithValidToken(t *testing.T) {
	m := NewMiddleware("secret")
	handler := m.Protect(func(w http.ResponseWriter, r *http.Request, ps httprouter.Params) {
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer secret")
	rec := httptest.NewRecorder()

	handler(rec, req, nil)

	if rec.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", rec.Code)
	}
}

func TestProtect_WithInvalidToken(t *testing.T) {
	m := NewMiddleware("secret")
	handler := m.Protect(func(w http.ResponseWriter, r *http.Request, ps httprouter.Params) {
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer wrong")
	rec := httptest.NewRecorder()

	handler(rec, req, nil)

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d", rec.Code)
	}
}

func TestProtect_WithNoToken(t *testing.T) {
	m := NewMiddleware("secret")
	handler := m.Protect(func(w http.ResponseWriter, r *http.Request, ps httprouter.Params) {
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()

	handler(rec, req, nil)

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d", rec.Code)
	}
}

func TestExtractToken_FromHeader(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer mytoken")
	token := extractToken(req)
	if token != "mytoken" {
		t.Errorf("expected 'mytoken', got '%s'", token)
	}
}

func TestExtractToken_FromQuery(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/?token=qtoken", nil)
	token := extractToken(req)
	if token != "qtoken" {
		t.Errorf("expected 'qtoken', got '%s'", token)
	}
}

func TestExtractToken_HeaderTakesPrecedence(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/?token=qtoken", nil)
	req.Header.Set("Authorization", "Bearer htoken")
	token := extractToken(req)
	if token != "htoken" {
		t.Errorf("expected 'htoken', got '%s'", token)
	}
}

func TestExtractToken_NoToken(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	token := extractToken(req)
	if token != "" {
		t.Errorf("expected empty string, got '%s'", token)
	}
}
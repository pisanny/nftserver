package api

import (
	"encoding/json"
	"log"
	"net/http"
	"strconv"

	"github.com/julienschmidt/httprouter"

	"github.com/vladimir/nftserver/auditlog"
	"github.com/vladimir/nftserver/auth"
	"github.com/vladimir/nftserver/config"
	"github.com/vladimir/nftserver/database"
	"github.com/vladimir/nftserver/firewall"
)

func NewServer(cfg *config.Config, db *database.Database, fw *firewall.FirewallManager, authMid *auth.Middleware, audit *auditlog.Logger) *httprouter.Router {
	router := httprouter.New()

	router.POST("/api/rules", authMid.Protect(createRuleHandler(db, fw, audit)))
	router.PUT("/api/rules/:id", authMid.Protect(updateRuleHandler(db, fw, audit)))
	router.DELETE("/api/rules/:id", authMid.Protect(deleteRuleHandler(db, fw, audit)))
	router.POST("/api/rules/:id/toggle", authMid.Protect(toggleRuleHandler(db, fw, audit)))
	router.GET("/api/rules", authMid.Protect(getRulesHandler(db)))
	router.GET("/api/rules/:id", authMid.Protect(getRuleHandler(db)))
	router.GET("/api/sync/:node", authMid.Protect(syncHandler(cfg, db)))

	return router
}

func extractID(ps httprouter.Params) (int, error) {
	id, err := strconv.Atoi(ps.ByName("id"))
	if err != nil {
		return 0, err
	}
	return id, nil
}

func createRuleHandler(db *database.Database, fw *firewall.FirewallManager, audit *auditlog.Logger) httprouter.Handle {
	return func(w http.ResponseWriter, r *http.Request, ps httprouter.Params) {
		var req struct {
			SourceIP   string             `json:"source_ip"`
			SourcePort *JSONStringOrNumber `json:"source_port"`
			DestIP     string             `json:"dest_ip"`
			DestPort   *JSONStringOrNumber `json:"dest_port"`
			Protocol   string             `json:"protocol"`
			Enabled    bool               `json:"enabled"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]string{"error": "invalid request"})
			return
		}
		sourcePort := ""
		destPort := ""
		if req.SourcePort != nil {
			sourcePort = req.SourcePort.String()
		}
		if req.DestPort != nil {
			destPort = req.DestPort.String()
		}
		id, err := db.CreateRule(req.SourceIP, sourcePort, req.DestIP, destPort, req.Protocol)
		if err != nil {
			audit.Write("create", 0, req, "error", err.Error())
			writeJSON(w, 500, map[string]string{"error": "database error"})
			return
		}
		enableErr := ""
		if req.Enabled {
			if err := fw.EnableRule(int(id), req.SourceIP, sourcePort, req.DestIP, destPort, req.Protocol); err != nil {
				enableErr = err.Error()
				log.Printf("warning: enable rule %d: %v", id, err)
			}
		}
		detail := map[string]interface{}{
			"id":          id,
			"source_ip":   req.SourceIP,
			"source_port": req.SourcePort,
			"dest_ip":     req.DestIP,
			"dest_port":   req.DestPort,
			"protocol":    req.Protocol,
			"enabled":     req.Enabled,
		}
		if enableErr != "" {
			audit.Write("create", int(id), detail, "warning", "firewall: "+enableErr)
		} else {
			audit.Write("create", int(id), detail, "success", "")
		}
		writeJSON(w, 201, detail)
	}
}

func updateRuleHandler(db *database.Database, fw *firewall.FirewallManager, audit *auditlog.Logger) httprouter.Handle {
	return func(w http.ResponseWriter, r *http.Request, ps httprouter.Params) {
		id, err := extractID(ps)
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": "invalid id"})
			return
		}
		oldRule, err := db.GetRuleByID(id)
		if err != nil {
			writeJSON(w, 404, map[string]string{"error": "not found"})
			return
		}
		var req struct {
			SourceIP   string             `json:"source_ip"`
			SourcePort *JSONStringOrNumber `json:"source_port"`
			DestIP     string             `json:"dest_ip"`
			DestPort   *JSONStringOrNumber `json:"dest_port"`
			Protocol   string             `json:"protocol"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]string{"error": "invalid request"})
			return
		}
		sourceIP := req.SourceIP
		sourcePort := ""
		destIP := req.DestIP
		destPort := ""
		protocol := req.Protocol
		if req.SourcePort != nil {
			sourcePort = req.SourcePort.String()
		}
		if req.DestPort != nil {
			destPort = req.DestPort.String()
		}
		if sourceIP == "" {
			sourceIP = oldRule.SourceIP
		}
		if sourcePort == "" {
			sourcePort = oldRule.SourcePort
		}
		if destIP == "" {
			destIP = oldRule.DestIP
		}
		if destPort == "" {
			destPort = oldRule.DestPort
		}
		if protocol == "" {
			protocol = oldRule.Protocol
		}
		fwErr := ""
		if oldRule.Enabled {
			if err := fw.DisableRule(id); err != nil {
				fwErr = "disable: " + err.Error()
			}
		}
		if err := db.UpdateRule(id, sourceIP, sourcePort, destIP, destPort, protocol); err != nil {
			audit.Write("update", id, map[string]interface{}{"old": oldRule, "new": req}, "error", err.Error())
			writeJSON(w, 500, map[string]string{"error": "database error"})
			return
		}
		if oldRule.Enabled {
			if err := fw.EnableRule(id, sourceIP, sourcePort, destIP, destPort, protocol); err != nil {
				fwErr = "enable: " + err.Error()
				log.Printf("warning: enable rule after update %d: %v", id, err)
			}
		}
		detail := map[string]interface{}{"old": oldRule, "new": map[string]interface{}{"source_ip": sourceIP, "source_port": sourcePort, "dest_ip": destIP, "dest_port": destPort, "protocol": protocol}}
		if fwErr != "" {
			audit.Write("update", id, detail, "warning", "firewall: "+fwErr)
		} else {
			audit.Write("update", id, detail, "success", "")
		}
		writeJSON(w, 200, map[string]string{"status": "updated"})
	}
}

func deleteRuleHandler(db *database.Database, fw *firewall.FirewallManager, audit *auditlog.Logger) httprouter.Handle {
	return func(w http.ResponseWriter, r *http.Request, ps httprouter.Params) {
		id, err := extractID(ps)
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": "invalid id"})
			return
		}
		fwErr := ""
		if err := fw.DisableRule(id); err != nil {
			fwErr = err.Error()
			log.Printf("warning: disable rule on delete %d: %v", id, err)
		}
		if err := db.DeleteRule(id); err != nil {
			audit.Write("delete", id, nil, "error", err.Error())
			writeJSON(w, 500, map[string]string{"error": "database error"})
			return
		}
		if fwErr != "" {
			audit.Write("delete", id, nil, "warning", "firewall: "+fwErr)
		} else {
			audit.Write("delete", id, nil, "success", "")
		}
		writeJSON(w, 200, map[string]string{"status": "deleted"})
	}
}

func toggleRuleHandler(db *database.Database, fw *firewall.FirewallManager, audit *auditlog.Logger) httprouter.Handle {
	return func(w http.ResponseWriter, r *http.Request, ps httprouter.Params) {
		id, err := extractID(ps)
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": "invalid id"})
			return
		}
		var req struct {
			Enabled bool `json:"enabled"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]string{"error": "invalid request"})
			return
		}
		rule, err := db.GetRuleByID(id)
		if err != nil {
			writeJSON(w, 404, map[string]string{"error": "not found"})
			return
		}
		if err := db.ToggleRule(id, req.Enabled); err != nil {
			audit.Write("toggle", id, map[string]bool{"enabled": req.Enabled}, "error", err.Error())
			writeJSON(w, 500, map[string]string{"error": "database error"})
			return
		}
		fwErr := ""
		if req.Enabled {
			if err := fw.EnableRule(id, rule.SourceIP, rule.SourcePort, rule.DestIP, rule.DestPort, rule.Protocol); err != nil {
				fwErr = err.Error()
				log.Printf("warning: enable rule %d: %v", id, err)
			}
		} else {
			if err := fw.DisableRule(id); err != nil {
				fwErr = err.Error()
				log.Printf("warning: disable rule %d: %v", id, err)
			}
		}
		if fwErr != "" {
			audit.Write("toggle", id, map[string]bool{"enabled": req.Enabled}, "warning", "firewall: "+fwErr)
		} else {
			audit.Write("toggle", id, map[string]bool{"enabled": req.Enabled}, "success", "")
		}
		writeJSON(w, 200, map[string]string{"status": "toggled"})
	}
}

func getRulesHandler(db *database.Database) httprouter.Handle {
	return func(w http.ResponseWriter, r *http.Request, ps httprouter.Params) {
		rules, err := db.GetAllRules()
		if err != nil {
			writeJSON(w, 500, map[string]string{"error": "database error"})
			return
		}
		writeJSON(w, 200, rules)
	}
}

func getRuleHandler(db *database.Database) httprouter.Handle {
	return func(w http.ResponseWriter, r *http.Request, ps httprouter.Params) {
		id, err := extractID(ps)
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": "invalid id"})
			return
		}
		rule, err := db.GetRuleByID(id)
		if err != nil {
			writeJSON(w, 404, map[string]string{"error": "not found"})
			return
		}
		writeJSON(w, 200, rule)
	}
}

func syncHandler(cfg *config.Config, db *database.Database) httprouter.Handle {
	return func(w http.ResponseWriter, r *http.Request, ps httprouter.Params) {
		rules, err := db.GetAllRules()
		if err != nil {
			writeJSON(w, 500, map[string]string{"error": "database error"})
			return
		}
		writeJSON(w, 200, rules)
	}
}

func writeJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(data)
}

package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/vladimir/nftserver/api"
	"github.com/vladimir/nftserver/auditlog"
	"github.com/vladimir/nftserver/auth"
	"github.com/vladimir/nftserver/config"
	"github.com/vladimir/nftserver/database"
	"github.com/vladimir/nftserver/firewall"
)

func main() {
	cfgPath := os.Getenv("CONFIG_FILE")
	if cfgPath == "" {
		cfgPath = "config.json"
	}

	cfg, err := config.LoadConfig(cfgPath)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}

	db, err := database.NewDatabase(cfg.Database)
	if err != nil {
		log.Fatalf("init database: %v", err)
	}
	defer db.Close()

	fw := firewall.NewFirewallManager(cfg.TableName, cfg.ChainName)
	if err := fw.Init(); err != nil {
		log.Printf("warning: firewall init: %v", err)
	}
	rules, err := db.GetAllRules()
	if err != nil {
		log.Printf("warning: load rules: %v", err)
	} else {
		fwRules := make([]firewall.FirewallRule, len(rules))
		for i, r := range rules {
			fwRules[i] = firewall.FirewallRule{
				ID:         r.ID,
				SourceIP:   r.SourceIP,
				SourcePort: r.SourcePort,
				DestIP:     r.DestIP,
				DestPort:   r.DestPort,
				Protocol:   r.Protocol,
				Enabled:    r.Enabled,
			}
		}
		if err := fw.RebuildAll(fwRules); err != nil {
			log.Printf("warning: rebuild rules: %v", err)
		}
	}

	audit, err := auditlog.New(auditlog.Config{
		LogFile:    cfg.Log.LogFile,
		MaxSize:    cfg.Log.MaxSize,
		MaxAge:     cfg.Log.MaxAge,
		MaxBackups: cfg.Log.MaxBackups,
	})
	if err != nil {
		log.Printf("warning: audit log: %v", err)
	}
	defer func() {
		if audit != nil {
			audit.Close()
		}
	}()

	authMid := auth.NewMiddleware(cfg.APIToken)
	router := api.NewServer(cfg, db, fw, authMid, audit)

	addr := fmt.Sprintf("%s:%d", cfg.Server.Host, cfg.Server.Port)
	server := &http.Server{
		Addr:    addr,
		Handler: router,
	}

	go func() {
		log.Printf("server listening on %s", addr)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("serve: %v", err)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	log.Println("shutting down...")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := server.Shutdown(ctx); err != nil {
		log.Fatalf("shutdown: %v", err)
	}

	log.Println("server stopped")
}

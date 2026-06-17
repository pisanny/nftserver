package database

import (
	"database/sql"
	"fmt"

	_ "github.com/mattn/go-sqlite3"
)

type Database struct {
	db *sql.DB
}

type FirewallRule struct {
	ID         int    `json:"id"`
	SourceIP   string `json:"source_ip"`
	SourcePort string `json:"source_port"`
	DestIP     string `json:"dest_ip"`
	DestPort   string `json:"dest_port"`
	Protocol   string `json:"protocol"`
	Enabled    bool   `json:"enabled"`
}

func NewDatabase(path string) (*Database, error) {
	db, err := sql.Open("sqlite3", fmt.Sprintf("file:%s?_journal_mode=WAL&_busy_timeout=5000", path))
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}

	d := &Database{db: db}
	if err := d.initTables(); err != nil {
		return nil, fmt.Errorf("init tables: %w", err)
	}

	return d, nil
}

func (d *Database) initTables() error {
	_, err := d.db.Exec(`
		CREATE TABLE IF NOT EXISTS firewall_rules (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			source_ip TEXT NOT NULL,
			source_port TEXT NOT NULL,
			dest_ip TEXT NOT NULL,
			dest_port TEXT NOT NULL,
			protocol TEXT NOT NULL,
			enabled INTEGER NOT NULL DEFAULT 1
		)
	`)
	return err
}

func (d *Database) Close() error {
	return d.db.Close()
}

func (d *Database) GetAllRules() ([]FirewallRule, error) {
	rows, err := d.db.Query(`SELECT id, source_ip, source_port, dest_ip, dest_port, protocol, enabled FROM firewall_rules ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("query rules: %w", err)
	}
	defer rows.Close()

	var rules []FirewallRule
	for rows.Next() {
		var r FirewallRule
		var enabled int
		if err := rows.Scan(&r.ID, &r.SourceIP, &r.SourcePort, &r.DestIP, &r.DestPort, &r.Protocol, &enabled); err != nil {
			return nil, fmt.Errorf("scan row: %w", err)
		}
		r.Enabled = enabled == 1
		rules = append(rules, r)
	}
	return rules, rows.Err()
}

func (d *Database) GetRuleByID(id int) (*FirewallRule, error) {
	var r FirewallRule
	var enabled int
	err := d.db.QueryRow(`SELECT id, source_ip, source_port, dest_ip, dest_port, protocol, enabled FROM firewall_rules WHERE id = ?`, id).Scan(&r.ID, &r.SourceIP, &r.SourcePort, &r.DestIP, &r.DestPort, &r.Protocol, &enabled)
	if err != nil {
		return nil, fmt.Errorf("query rule by id: %w", err)
	}
	r.Enabled = enabled == 1
	return &r, nil
}

func (d *Database) CreateRule(sourceIP, sourcePort, destIP, destPort, protocol string) (int64, error) {
	result, err := d.db.Exec(`INSERT INTO firewall_rules (source_ip, source_port, dest_ip, dest_port, protocol, enabled) VALUES (?, ?, ?, ?, ?, ?)`, sourceIP, sourcePort, destIP, destPort, protocol, 1)
	if err != nil {
		return 0, fmt.Errorf("insert rule: %w", err)
	}
	return result.LastInsertId()
}

func (d *Database) UpdateRule(id int, sourceIP, sourcePort, destIP, destPort, protocol string) error {
	_, err := d.db.Exec(`UPDATE firewall_rules SET source_ip = ?, source_port = ?, dest_ip = ?, dest_port = ?, protocol = ? WHERE id = ?`, sourceIP, sourcePort, destIP, destPort, protocol, id)
	if err != nil {
		return fmt.Errorf("update rule: %w", err)
	}
	return nil
}

func (d *Database) DeleteRule(id int) error {
	_, err := d.db.Exec(`DELETE FROM firewall_rules WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete rule: %w", err)
	}
	return nil
}

func (d *Database) ToggleRule(id int, enabled bool) error {
	enabledInt := 0
	if enabled {
		enabledInt = 1
	}
	_, err := d.db.Exec(`UPDATE firewall_rules SET enabled = ? WHERE id = ?`, enabledInt, id)
	if err != nil {
		return fmt.Errorf("toggle rule: %w", err)
	}
	return nil
}

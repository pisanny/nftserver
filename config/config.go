package config

import (
	"encoding/json"
	"fmt"
	"os"
)

type Node struct {
	Name     string `json:"name"`
	Host     string `json:"host"`
	APIToken string `json:"api_token"`
}

type LogConfig struct {
	LogFile    string `json:"log_file"`
	MaxSize    int64  `json:"log_max_size"`
	MaxAge     int    `json:"log_max_age"`
	MaxBackups int    `json:"log_max_backups"`
}

type Config struct {
	Server    ServerConfig `json:"server"`
	Database  string       `json:"database"`
	APIToken  string       `json:"api_token"`
	Nodes     []Node      `json:"nodes"`
	TableName string      `json:"table_name"`
	ChainName string      `json:"chain_name"`
	Log       LogConfig   `json:"log"`
}

type ServerConfig struct {
	Host string `json:"host"`
	Port int    `json:"port"`
}

func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}

	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse json config: %w", err)
	}

	return &cfg, nil
}

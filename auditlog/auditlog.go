package auditlog

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

type Config struct {
	LogFile     string `json:"log_file"`
	MaxSize     int64  `json:"log_max_size"`
	MaxAge      int    `json:"log_max_age"`
	MaxBackups  int    `json:"log_max_backups"`
}

type Entry struct {
	Time   time.Time   `json:"time"`
	Action string      `json:"action"`
	RuleID int         `json:"rule_id"`
	Detail interface{} `json:"detail,omitempty"`
	Status string      `json:"status"`
	Error  string      `json:"error,omitempty"`
}

type Logger struct {
	mu       sync.Mutex
	file     *os.File
	cfg      Config
	dir      string
	name     string
	curSize  int64
	lastRot time.Time
}

func New(cfg Config) (*Logger, error) {
	if cfg.LogFile == "" {
		return &Logger{cfg: cfg}, nil
	}
	if cfg.MaxSize <= 0 {
		cfg.MaxSize = 10 * 1024 * 1024
	}
	if cfg.MaxAge <= 0 {
		cfg.MaxAge = 30
	}
	if cfg.MaxBackups <= 0 {
		cfg.MaxBackups = 7
	}

	abs, _ := filepath.Abs(cfg.LogFile)
	cfg.LogFile = abs

	l := &Logger{
		cfg:     cfg,
		dir:     filepath.Dir(abs),
		name:    filepath.Base(abs),
		lastRot: time.Now(),
	}

	os.MkdirAll(l.dir, 0755)

	f, err := os.OpenFile(cfg.LogFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return nil, fmt.Errorf("open log file: %w", err)
	}
	l.file = f

	info, _ := f.Stat()
	if info != nil {
		l.curSize = info.Size()
	}

	return l, nil
}

func (l *Logger) Write(action string, ruleID int, detail interface{}, status string, errMsg string) {
	if l.cfg.LogFile == "" {
		return
	}

	e := Entry{
		Time:   time.Now(),
		Action: action,
		RuleID: ruleID,
		Detail: detail,
		Status: status,
		Error:  errMsg,
	}

	data, _ := json.Marshal(e)
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.file == nil {
		return
	}

	l.file.Write(append(data, '\n'))
	l.curSize += int64(len(data)) + 1

	l.rotateIfNeeded()
}

func (l *Logger) rotateIfNeeded() {
	now := time.Now()

	rotate := false
	if l.curSize >= l.cfg.MaxSize {
		rotate = true
	}
	if now.Sub(l.lastRot) > 24*time.Hour {
		rotate = true
	}
	if !rotate {
		return
	}

	l.file.Close()
	l.file = nil

	ts := now.Format("20060102-150405")
	rotated := fmt.Sprintf("%s/%s.%s", l.dir, l.name, ts)
	os.Rename(l.cfg.LogFile, rotated)

	f, err := os.OpenFile(l.cfg.LogFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		return
	}
	l.file = f
	l.curSize = 0
	l.lastRot = now

	l.cleanup()
}

func (l *Logger) cleanup() {
	entries, _ := filepath.Glob(l.name + ".*")
	if entries == nil {
		entries, _ = filepath.Glob(filepath.Join(l.dir, l.name+".*"))
	}

	if len(entries) == 0 {
		return
	}

	now := time.Now()
	type logFile struct {
		path string
		time time.Time
	}
	var files []logFile

	for _, p := range entries {
		info, err := os.Stat(p)
		if err != nil {
			continue
		}
		files = append(files, logFile{path: p, time: info.ModTime()})
	}

	sort.Slice(files, func(i, j int) bool {
		return files[i].time.After(files[j].time)
	})

	for i, f := range files {
		if i >= l.cfg.MaxBackups {
			os.Remove(f.path)
			continue
		}
		if now.Sub(f.time) > time.Duration(l.cfg.MaxAge)*24*time.Hour {
			os.Remove(f.path)
		}
	}
}

func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		return l.file.Close()
	}
	return nil
}

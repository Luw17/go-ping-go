package config

import (
	"fmt"
	"os"
	"strconv"
)

// Config holds application runtime configuration loaded from environment variables.
type Config struct {
	Addr               string
	APIKey             string
	LogLevel           string
	DatabaseURL        string
	MonitorWorkers     int
	CheckRetentionDays int
	SSLAlertDays       int
	AllowPrivateNets   bool
	MetricsPublic      bool
}

// Load reads configuration from environment variables with sensible self-hosted defaults.
func Load() (Config, error) {
	cfg := Config{
		Addr:               getEnv("GOPINGGO_ADDR", ":8080"),
		APIKey:             os.Getenv("GOPINGGO_API_KEY"),
		LogLevel:           getEnv("GOPINGGO_LOG_LEVEL", "info"),
		DatabaseURL:        os.Getenv("DATABASE_URL"),
		MonitorWorkers:     getEnvInt("GOPINGGO_MONITOR_WORKERS", 10),
		CheckRetentionDays: getEnvInt("GOPINGGO_CHECK_RETENTION_DAYS", 30),
		SSLAlertDays:       getEnvInt("GOPINGGO_SSL_ALERT_DAYS", 14),
		AllowPrivateNets:   getEnvBool("GOPINGGO_ALLOW_PRIVATE_NETS", false),
		MetricsPublic:      getEnvBool("GOPINGGO_METRICS_PUBLIC", false),
	}

	if cfg.DatabaseURL == "" {
		return Config{}, fmt.Errorf("DATABASE_URL is required")
	}

	return cfg, nil
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func getEnvInt(key string, fallback int) int {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return fallback
	}
	return n
}

func getEnvBool(key string, fallback bool) bool {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return fallback
	}
	return b
}

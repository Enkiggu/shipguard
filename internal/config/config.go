package config

import (
	"os"
	"strconv"
	"strings"
)

type Config struct {
	Environment         string
	Port                int
	DatabaseURL         string
	RedisURL            string
	NatsURL             string
	MinioEndpoint       string
	MinioAccessKey      string
	MinioSecretKey      string
	MinioBucket         string
	MinioUseSSL         bool
	JWTSecret           string
	GitHubAppID         int64
	GitHubPrivateKey    string
	GitHubWebhookSecret string
	BaseURL             string
	AllowedOrigins      []string
	DemoPassword        string
}

func Load() *Config {
	return &Config{
		Environment:         getEnv("ENVIRONMENT", "development"),
		Port:                getEnvAsInt("PORT", 8080),
		DatabaseURL:         getEnv("DATABASE_URL", "postgres://shipguard@localhost:5432/shipguard?sslmode=disable"),
		RedisURL:            getEnv("REDIS_URL", "localhost:6379"),
		NatsURL:             getEnv("NATS_URL", "nats://localhost:4222"),
		MinioEndpoint:       getEnv("MINIO_ENDPOINT", "localhost:9000"),
		MinioAccessKey:      getEnv("MINIO_ACCESS_KEY", "local-development"),
		MinioSecretKey:      getEnv("MINIO_SECRET_KEY", "local-development"),
		MinioBucket:         getEnv("MINIO_BUCKET", "shipguard-artifacts"),
		MinioUseSSL:         getEnvAsBool("MINIO_USE_SSL", false),
		JWTSecret:           getEnv("JWT_SECRET", "local-development-only"),
		GitHubAppID:         int64(getEnvAsInt("GITHUB_APP_ID", 123456)),
		GitHubPrivateKey:    getEnv("GITHUB_PRIVATE_KEY", ""),
		GitHubWebhookSecret: getEnv("GITHUB_WEBHOOK_SECRET", "local-development-only"),
		BaseURL:             getEnv("BASE_URL", "http://localhost:8080"),
		AllowedOrigins:      getEnvList("ALLOWED_ORIGINS", []string{"http://localhost:3000"}),
		DemoPassword:        getEnv("DEMO_PASSWORD", ""),
	}
}

func getEnvList(key string, defaultVal []string) []string {
	value := getEnv(key, "")
	if value == "" {
		return defaultVal
	}

	items := strings.Split(value, ",")
	result := make([]string, 0, len(items))
	for _, item := range items {
		if trimmed := strings.TrimSpace(item); trimmed != "" {
			result = append(result, trimmed)
		}
	}
	if len(result) == 0 {
		return defaultVal
	}
	return result
}

func getEnv(key, defaultVal string) string {
	if val, exists := os.LookupEnv(key); exists && val != "" {
		return val
	}
	return defaultVal
}

func getEnvAsInt(key string, defaultVal int) int {
	valStr := getEnv(key, "")
	if val, err := strconv.Atoi(valStr); err == nil {
		return val
	}
	return defaultVal
}

func getEnvAsBool(key string, defaultVal bool) bool {
	valStr := getEnv(key, "")
	if val, err := strconv.ParseBool(valStr); err == nil {
		return val
	}
	return defaultVal
}

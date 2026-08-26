package ratelimit

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

type Limiter interface {
	Allow(ctx context.Context, key string, maxRequests int64, window time.Duration) (bool, int64, time.Duration, error)
}

type RedisLimiter struct {
	client *redis.Client
}

func NewRedisLimiter(client *redis.Client) *RedisLimiter {
	return &RedisLimiter{client: client}
}

// Allow implements a sliding window rate limiter using Redis sorted sets (ZADD, ZREMRANGEBYSCORE, ZCARD)
func (r *RedisLimiter) Allow(ctx context.Context, key string, maxRequests int64, window time.Duration) (bool, int64, time.Duration, error) {
	now := time.Now().UnixNano()
	windowStart := now - window.Nanoseconds()
	redisKey := fmt.Sprintf("ratelimit:%s", key)

	pipe := r.client.TxPipeline()
	pipe.ZRemRangeByScore(ctx, redisKey, "0", fmt.Sprintf("%d", windowStart))
	countCmd := pipe.ZCard(ctx, redisKey)
	pipe.ZAdd(ctx, redisKey, redis.Z{Score: float64(now), Member: fmt.Sprintf("%d", now)})
	pipe.Expire(ctx, redisKey, window*2)

	_, err := pipe.Exec(ctx)
	if err != nil {
		return true, maxRequests, 0, err // Fail open on Redis connectivity error to prevent hard denial
	}

	currentCount := countCmd.Val()
	if currentCount >= maxRequests {
		return false, 0, window, nil
	}

	remaining := maxRequests - (currentCount + 1)
	return true, remaining, 0, nil
}

type MemoryLimiter struct {
	mu       sync.Mutex
	requests map[string][]int64
}

func NewMemoryLimiter() *MemoryLimiter {
	return &MemoryLimiter{
		requests: make(map[string][]int64),
	}
}

func (m *MemoryLimiter) Allow(ctx context.Context, key string, maxRequests int64, window time.Duration) (bool, int64, time.Duration, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := time.Now().UnixNano()
	cutoff := now - window.Nanoseconds()

	timestamps := m.requests[key]
	valid := make([]int64, 0, len(timestamps))
	for _, ts := range timestamps {
		if ts > cutoff {
			valid = append(valid, ts)
		}
	}

	if int64(len(valid)) >= maxRequests {
		m.requests[key] = valid
		return false, 0, window, nil
	}

	valid = append(valid, now)
	m.requests[key] = valid
	remaining := maxRequests - int64(len(valid))
	return true, remaining, 0, nil
}

func Middleware(limiter Limiter, maxRequests int64, window time.Duration, keyFunc func(r *http.Request) string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			key := keyFunc(r)
			allowed, remaining, retryAfter, err := limiter.Allow(r.Context(), key, maxRequests, window)
			if err != nil {
				// Log but allow
			}

			w.Header().Set("X-RateLimit-Limit", fmt.Sprintf("%d", maxRequests))
			w.Header().Set("X-RateLimit-Remaining", fmt.Sprintf("%d", remaining))

			if !allowed {
				w.Header().Set("Retry-After", fmt.Sprintf("%d", int(retryAfter.Seconds())))
				http.Error(w, `{"code":"RATE_LIMITED","message":"Too many requests. Please slow down."}`, http.StatusTooManyRequests)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

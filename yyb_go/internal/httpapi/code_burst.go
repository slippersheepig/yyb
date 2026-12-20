package httpapi

import (
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultCodeBurstLimit  = 10
	defaultCodeBurstWindow = 10 * time.Minute
)

type codeBurstKey struct {
	accountID int64
	appID     string
}

// codeBurstLimiter enforces a sliding-window burst cap per (account, app_id) on
// /wxapp/getCode (/wx/code) so runaway external callers receive HTTP 429 +
// Retry-After instead of hammering WeChat into an account lock.
type codeBurstLimiter struct {
	limit  int
	window time.Duration
	now    func() time.Time

	mu   sync.Mutex
	hits map[codeBurstKey][]time.Time
}

func newCodeBurstLimiterFromEnv() *codeBurstLimiter {
	limit := defaultCodeBurstLimit
	if raw := strings.TrimSpace(os.Getenv("YYB_CODE_BURST_LIMIT")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil {
			if n <= 0 {
				limit = 0
			} else {
				limit = n
			}
		}
	}
	window := defaultCodeBurstWindow
	if raw := strings.TrimSpace(os.Getenv("YYB_CODE_BURST_WINDOW")); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d > 0 {
			window = d
		} else if sec, err := strconv.Atoi(raw); err == nil && sec > 0 {
			window = time.Duration(sec) * time.Second
		}
	}
	return &codeBurstLimiter{
		limit:  limit,
		window: window,
		now:    time.Now,
		hits:   make(map[codeBurstKey][]time.Time),
	}
}

func (l *codeBurstLimiter) allow(accountID int64, appID string) (bool, int) {
	if l == nil || l.limit <= 0 || l.window <= 0 || accountID <= 0 {
		return true, 0
	}
	key := codeBurstKey{
		accountID: accountID,
		appID:     strings.ToLower(strings.TrimSpace(appID)),
	}
	now := l.now()
	cutoff := now.Add(-l.window)

	l.mu.Lock()
	defer l.mu.Unlock()

	prev := l.hits[key]
	valid := prev[:0]
	for _, ts := range prev {
		if ts.After(cutoff) {
			valid = append(valid, ts)
		}
	}
	if len(valid) >= l.limit {
		l.hits[key] = valid
		wait := valid[0].Add(l.window).Sub(now)
		retrySec := int(math.Ceil(wait.Seconds()))
		if retrySec < 1 {
			retrySec = 1
		}
		return false, retrySec
	}
	valid = append(valid, now)
	l.hits[key] = valid
	return true, 0
}

func formatBurstLimitMessage(limit int, window time.Duration, retryAfter int) string {
	return fmt.Sprintf("code request burst limit exceeded (max %d per %s); retry after %ds", limit, window, retryAfter)
}

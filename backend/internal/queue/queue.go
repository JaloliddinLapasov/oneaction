// Package queue publishes scan jobs to Redis for the scanner worker.
package queue

import (
	"context"
	"encoding/json"

	"github.com/redis/go-redis/v9"
)

// ScanJobsKey must match scanner/internal/jobs.QueueKey.
const ScanJobsKey = "oneaction:scan_jobs"

type Publisher interface {
	EnqueueScan(ctx context.Context, scanID string) error
}

type Redis struct{ c *redis.Client }

func NewRedis(url string) (*Redis, error) {
	opt, err := redis.ParseURL(url)
	if err != nil {
		return nil, err
	}
	return &Redis{c: redis.NewClient(opt)}, nil
}

func (r *Redis) Ping(ctx context.Context) error { return r.c.Ping(ctx).Err() }
func (r *Redis) Close() error                   { return r.c.Close() }

// The job only carries the scan id: the worker re-reads domain and ownership
// from PostgreSQL itself and never trusts targets taken from the queue.
func (r *Redis) EnqueueScan(ctx context.Context, scanID string) error {
	b, _ := json.Marshal(map[string]string{"scan_id": scanID})
	return r.c.LPush(ctx, ScanJobsKey, b).Err()
}

// Command worker is the isolated scanner process. It runs in its own
// container, only consumes jobs from Redis and writes results to PostgreSQL.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"github.com/oneaction/oneaction/scanner/internal/envfile"
	"github.com/oneaction/oneaction/scanner/internal/jobs"
	"github.com/oneaction/oneaction/scanner/internal/scan"
	"github.com/oneaction/oneaction/scanner/internal/store"
)

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	if p, err := envfile.Load(); err != nil {
		log.Fatalf("read .env: %v", err)
	} else if p != "" {
		log.Printf("loaded settings from %s", p)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	pool, err := pgxpool.New(ctx, getenv("DATABASE_URL", "postgres://oneaction:oneaction@localhost:5432/oneaction?sslmode=disable"))
	if err != nil {
		log.Fatalf("database: %v", err)
	}
	defer pool.Close()
	if err := pool.Ping(ctx); err != nil {
		log.Fatalf("database ping: %v", err)
	}

	opt, err := redis.ParseURL(getenv("REDIS_URL", "redis://localhost:6379/0"))
	if err != nil {
		log.Fatalf("redis: %v", err)
	}
	rdb := redis.NewClient(opt)
	defer rdb.Close()

	concurrency, _ := strconv.Atoi(getenv("WORKER_CONCURRENCY", "4"))
	if concurrency < 1 {
		concurrency = 1
	}
	runner := &scan.Runner{Store: store.New(pool)}

	log.Printf("ONEAction scanner worker started (concurrency=%d)", concurrency)
	var wg sync.WaitGroup
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				res, err := rdb.BRPop(ctx, 5*time.Second, jobs.QueueKey).Result()
				if errors.Is(err, redis.Nil) || ctx.Err() != nil {
					continue
				}
				if err != nil {
					log.Printf("redis: %v", err)
					time.Sleep(2 * time.Second)
					continue
				}
				var job jobs.ScanJob
				if err := json.Unmarshal([]byte(res[1]), &job); err != nil || job.ScanID == "" {
					log.Printf("bad job %q", res[1])
					continue
				}
				scanCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
				if err := runner.Run(scanCtx, job.ScanID); err != nil {
					log.Printf("scan %s: %v", job.ScanID, err)
				}
				cancel()
			}
		}()
	}
	wg.Wait()
	log.Println("worker stopped")
}

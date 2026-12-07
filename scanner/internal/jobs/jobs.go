// Package jobs defines the Redis queue contract shared with the API.
package jobs

// QueueKey must match backend/internal/queue.ScanJobsKey.
const QueueKey = "oneaction:scan_jobs"

// ScanJob only carries the scan id. The worker loads the domain and its
// ownership status from PostgreSQL and never trusts a target from the queue.
type ScanJob struct {
	ScanID string `json:"scan_id"`
}

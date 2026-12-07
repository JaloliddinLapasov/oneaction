package feeds

import (
	"context"
	"fmt"
	"net/http"
	"time"
)

type Syncer struct {
	Store  *Store
	NVD    *NVDClient
	KEVURL string
	HTTP   *http.Client
	Log    func(format string, args ...any)
	Now    func() time.Time
}

// SyncNVD fetches everything modified since the stored watermark (or the whole
// database on the first run) and only advances the watermark on success,
// so an interrupted run is simply repeated next time.
func (s *Syncer) SyncNVD(ctx context.Context) (int, error) {
	from, err := s.Store.Watermark(ctx, "nvd")
	if err != nil {
		return 0, err
	}
	runStart := s.Now().UTC()
	if !from.IsZero() {
		from = from.Add(-time.Hour) // small overlap; upserts are idempotent
	}
	if from.IsZero() {
		s.Log("nvd: no watermark, starting full sync (slow without NVD_API_KEY)")
	}
	total := 0
	for _, w := range Windows(from, runStart) {
		err := s.NVD.Fetch(ctx, w, func(recs []Record) error {
			total += len(recs)
			return s.Store.SaveRecords(ctx, recs)
		})
		if err != nil {
			_ = s.Store.SetState(context.WithoutCancel(ctx), "nvd", nil, "error: "+err.Error())
			return total, err
		}
	}
	return total, s.Store.SetState(ctx, "nvd", &runStart, fmt.Sprintf("ok: %d CVEs", total))
}

func (s *Syncer) SyncKEV(ctx context.Context) (int, error) {
	version, entries, err := FetchKEV(ctx, s.HTTP, s.KEVURL)
	if err != nil {
		_ = s.Store.SetState(context.WithoutCancel(ctx), "cisa_kev", nil, "error: "+err.Error())
		return 0, err
	}
	n, err := s.Store.MarkKEV(ctx, entries)
	if err != nil {
		return 0, err
	}
	now := s.Now().UTC()
	return n, s.Store.SetState(ctx, "cisa_kev", &now, "ok: catalog "+version)
}

// FillStubs fetches NVD details for up to limit KEV-only CVEs.
func (s *Syncer) FillStubs(ctx context.Context, limit int) (int, error) {
	ids, err := s.Store.Stubs(ctx, limit)
	if err != nil {
		return 0, err
	}
	n := 0
	for i, id := range ids {
		if i > 0 {
			if err := sleep(ctx, s.NVD.Delay); err != nil {
				return n, err
			}
		}
		r, err := s.NVD.FetchByID(ctx, id)
		if err != nil {
			return n, err
		}
		if r == nil {
			continue
		}
		if err := s.Store.SaveRecords(ctx, []Record{*r}); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

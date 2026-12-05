package server

import (
	"context"
	"os"
	"time"
)

// RunScheduled runs the configured backup and copy jobs until ctx ends. Each
// job first runs one interval after start, then every interval; a failure is
// logged and retried at the next tick.
func (s *Server) RunScheduled(ctx context.Context) {
	if b := s.cfg.Backup; b != nil {
		d, _ := parseInterval(b.Interval)
		go s.every(ctx, d, "scheduled backup", func(ctx context.Context) error {
			res, err := s.RunBackup(ctx, b.URL)
			if err == nil {
				s.logger.Printf("scheduled backup: %v (%v bytes)", res["target"], res["bytes"])
			}
			return err
		})
	}
	if j := s.cfg.Copy; j != nil {
		d, _ := parseInterval(j.Interval)
		go s.every(ctx, d, "scheduled copy", func(ctx context.Context) error {
			rep, err := s.RunCopy(ctx, j.URL, os.Getenv(j.TokenEnv))
			if err == nil && rep.Changes > 0 {
				s.logger.Printf("scheduled copy: %s", rep.Describe())
			}
			return err
		})
	}
}

func (s *Server) every(ctx context.Context, d time.Duration, name string, fn func(context.Context) error) {
	t := time.NewTicker(d)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := fn(ctx); err != nil && ctx.Err() == nil {
				s.logger.Printf("%s failed: %v", name, err)
			}
		}
	}
}

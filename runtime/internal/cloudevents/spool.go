// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Audit spool that keeps undelivered event batches and resends them later.

package cloudevents

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// EnableSpool keeps batches that ztop-events did not take in dir (audit spool, RT-17,
// M-LOG-04) and resends them, oldest first, every retry interval until they are taken. Past
// max bytes the oldest batches are dropped and counted. Call it right after New.
func (p *Publisher) EnableSpool(dir string, max int64, retry time.Duration) error {
	if p.URL == "" {
		return nil
	}
	sp, err := openSpool(dir, max)
	if err != nil {
		return err
	}
	if retry <= 0 {
		retry = 10 * time.Second
	}
	p.spool = sp
	go func() {
		t := time.NewTicker(retry)
		defer t.Stop()
		for {
			select {
			case <-p.done:
				return
			case <-t.C:
				p.drainSpool()
			}
		}
	}()
	if n, _ := sp.stats(); n > 0 {
		p.Log.Info("audit spool has undelivered events from the last run", "batches", n)
	}
	return nil
}

// Spooled returns the number of batches waiting in the spool.
func (p *Publisher) Spooled() int {
	if p.spool == nil {
		return 0
	}
	n, _ := p.spool.stats()
	return n
}

func (p *Publisher) drainSpool() {
	for {
		name, body, ok := p.spool.oldest()
		if !ok {
			return
		}
		if !p.post(body) {
			return
		}
		p.spool.remove(name)
	}
}

// spool keeps one file per batch: <unix nanos>-<events>.json.
type spool struct {
	mu      sync.Mutex
	dir     string
	max     int64
	dropped int64
}

func openSpool(dir string, max int64) (*spool, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if max <= 0 {
		max = 128 << 20
	}
	return &spool{dir: dir, max: max}, nil
}

func (s *spool) files() []os.DirEntry {
	ents, _ := os.ReadDir(s.dir)
	out := ents[:0]
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".json") {
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out
}

func (s *spool) put(body []byte, events int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	name := fmt.Sprintf("%020d-%d.json", time.Now().UnixNano(), events)
	tmp := filepath.Join(s.dir, name+".tmp")
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(s.dir, name)); err != nil {
		return err
	}
	var total int64
	fs := s.files()
	for _, e := range fs {
		if i, err := e.Info(); err == nil {
			total += i.Size()
		}
	}
	for i := 0; total > s.max && i < len(fs)-1; i++ {
		info, err := fs[i].Info()
		if err != nil {
			continue
		}
		_ = os.Remove(filepath.Join(s.dir, fs[i].Name()))
		total -= info.Size()
		if parts := strings.SplitN(strings.TrimSuffix(fs[i].Name(), ".json"), "-", 2); len(parts) == 2 {
			n, _ := strconv.ParseInt(parts[1], 10, 64)
			s.dropped += n
		}
	}
	return nil
}

func (s *spool) oldest() (string, []byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.files() {
		b, err := os.ReadFile(filepath.Join(s.dir, e.Name()))
		if err == nil {
			return e.Name(), b, true
		}
	}
	return "", nil, false
}

func (s *spool) remove(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = os.Remove(filepath.Join(s.dir, name))
}

func (s *spool) stats() (int, int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.files()), s.dropped
}

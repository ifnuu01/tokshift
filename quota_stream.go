package main

import (
	"context"
	"fmt"
	"strings"
	"sync"
)

const (
	// DefaultMaxConcurrentWorkers limits parallel quota fetching to 3 workers
	// to avoid triggering OAuth / Google rate limits.
	DefaultMaxConcurrentWorkers = 3
)

// QuotaUpdateEvent notifies consumers when an account's quota has been fetched.
type QuotaUpdateEvent struct {
	Email string
	Quota *AccountQuota
	Err   error
}

// QuotaStreamer orchestrates background quota streaming with a concurrent worker pool,
// non-blocking event notifications, and stale-while-revalidate caching.
type QuotaStreamer struct {
	mu         sync.RWMutex
	vault      *Vault
	inspector  *QuotaInspector
	cache      *QuotaCache
	maxWorkers int

	jobQueue chan string
	events   chan QuotaUpdateEvent

	fetching map[string]bool
	queued   map[string]bool
	quotas   map[string]*AccountQuota
	errors   map[string]error

	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	started bool
	stopped bool

	// FetchFn allows overriding the fetch logic (useful for testing and mocking)
	FetchFn func(vault *Vault, email string) (*AccountQuota, error)
}

// NewQuotaStreamer creates a new QuotaStreamer instance.
// It loads all available cached quotas immediately into memory (< 10ms) adhering to Stale-While-Revalidate.
func NewQuotaStreamer(vault *Vault, inspector *QuotaInspector, maxWorkers int) *QuotaStreamer {
	if maxWorkers <= 0 {
		maxWorkers = DefaultMaxConcurrentWorkers
	}
	if inspector == nil {
		inspector = GetDefaultInspector()
	}

	qs := &QuotaStreamer{
		vault:      vault,
		inspector:  inspector,
		cache:      inspector.Cache,
		maxWorkers: maxWorkers,
		jobQueue:   make(chan string, 128),
		events:     make(chan QuotaUpdateEvent, 128),
		fetching:   make(map[string]bool),
		queued:     make(map[string]bool),
		quotas:     make(map[string]*AccountQuota),
		errors:     make(map[string]error),
	}

	// Stale-While-Revalidate: Seed in-memory cache immediately from disk/cache
	qs.loadInitialCache()

	return qs
}

// loadInitialCache populates the in-memory quotas map with cached entries (< 10ms)
func (qs *QuotaStreamer) loadInitialCache() {
	qs.mu.Lock()
	defer qs.mu.Unlock()

	if qs.vault == nil || qs.cache == nil {
		return
	}

	for _, acc := range qs.vault.Accounts {
		cleanEmail := strings.ToLower(strings.TrimSpace(acc.Email))
		if cached, ok := qs.cache.GetStale(cleanEmail); ok && cached != nil {
			qs.quotas[cleanEmail] = cached
		}
	}
}

// Start launches the worker pool and enqueues all accounts needing revalidation.
func (qs *QuotaStreamer) Start(parentCtx context.Context) {
	qs.mu.Lock()
	if qs.started || qs.stopped {
		qs.mu.Unlock()
		return
	}
	qs.started = true

	if parentCtx == nil {
		parentCtx = context.Background()
	}
	qs.ctx, qs.cancel = context.WithCancel(parentCtx)

	// Launch worker pool goroutines
	for i := 0; i < qs.maxWorkers; i++ {
		qs.wg.Add(1)
		go qs.workerLoop()
	}
	qs.mu.Unlock()

	// Enqueue expired or missing accounts
	qs.EnqueueExpired(false)
}

// Stop gracefully terminates all worker pool goroutines.
func (qs *QuotaStreamer) Stop() {
	qs.mu.Lock()
	if !qs.started || qs.stopped {
		qs.mu.Unlock()
		return
	}
	qs.stopped = true
	if qs.cancel != nil {
		qs.cancel()
	}
	qs.mu.Unlock()

	qs.wg.Wait()
}

// SetVault updates the target vault in a thread-safe manner
func (qs *QuotaStreamer) SetVault(vault *Vault) {
	qs.mu.Lock()
	defer qs.mu.Unlock()
	qs.vault = vault
}

// Events returns the read-only channel for quota update events
func (qs *QuotaStreamer) Events() <-chan QuotaUpdateEvent {
	return qs.events
}

// IsFetching checks whether an account is currently being fetched or queued
func (qs *QuotaStreamer) IsFetching(email string) bool {
	qs.mu.RLock()
	defer qs.mu.RUnlock()
	clean := strings.ToLower(strings.TrimSpace(email))
	return qs.fetching[clean] || qs.queued[clean]
}

// IsFetchingAny returns true if any account is currently being fetched or queued
func (qs *QuotaStreamer) IsFetchingAny() bool {
	qs.mu.RLock()
	defer qs.mu.RUnlock()
	return len(qs.fetching) > 0 || len(qs.queued) > 0
}

// GetFetchingMap returns a snapshot map of all accounts currently being fetched or queued
func (qs *QuotaStreamer) GetFetchingMap() map[string]bool {
	qs.mu.RLock()
	defer qs.mu.RUnlock()

	res := make(map[string]bool, len(qs.fetching)+len(qs.queued))
	for k, v := range qs.fetching {
		if v {
			res[k] = true
		}
	}
	for k, v := range qs.queued {
		if v {
			res[k] = true
		}
	}
	return res
}

// GetQuota returns cached quota for the given account if present in memory
func (qs *QuotaStreamer) GetQuota(email string) (*AccountQuota, bool) {
	qs.mu.RLock()
	defer qs.mu.RUnlock()
	clean := strings.ToLower(strings.TrimSpace(email))
	q, ok := qs.quotas[clean]
	if ok && q != nil {
		copyQ := *q
		return &copyQ, true
	}
	return nil, false
}

// GetAllQuotas returns a snapshot copy of all in-memory account quotas
func (qs *QuotaStreamer) GetAllQuotas() map[string]*AccountQuota {
	qs.mu.RLock()
	defer qs.mu.RUnlock()

	res := make(map[string]*AccountQuota, len(qs.quotas))
	for k, v := range qs.quotas {
		if v != nil {
			copyQ := *v
			res[k] = &copyQ
		}
	}
	return res
}

// Enqueue adds an account to the fetch queue. If force is true, cached values are invalidated.
func (qs *QuotaStreamer) Enqueue(email string, force bool) bool {
	clean := strings.ToLower(strings.TrimSpace(email))
	if clean == "" {
		return false
	}

	qs.mu.Lock()
	if qs.stopped || !qs.started {
		qs.mu.Unlock()
		return false
	}

	// Avoid duplicate enqueue if already in progress
	if qs.queued[clean] || qs.fetching[clean] {
		qs.mu.Unlock()
		return false
	}

	if force && qs.cache != nil {
		qs.cache.Delete(clean)
	}

	qs.queued[clean] = true
	qs.mu.Unlock()

	select {
	case qs.jobQueue <- clean:
		return true
	default:
		// Queue full
		qs.mu.Lock()
		delete(qs.queued, clean)
		qs.mu.Unlock()
		return false
	}
}

// EnqueueExpired checks all vault accounts and queues any that have no quota or an expired quota.
func (qs *QuotaStreamer) EnqueueExpired(force bool) {
	qs.mu.RLock()
	if qs.vault == nil {
		qs.mu.RUnlock()
		return
	}
	accounts := make([]string, len(qs.vault.Accounts))
	for i, a := range qs.vault.Accounts {
		accounts[i] = a.Email
	}
	cache := qs.cache
	qs.mu.RUnlock()

	for _, email := range accounts {
		clean := strings.ToLower(strings.TrimSpace(email))
		needsFetch := force

		if !needsFetch {
			if cache == nil || cache.IsExpired(clean, DefaultQuotaCacheTTL) {
				needsFetch = true
			}
		}

		if needsFetch {
			qs.Enqueue(clean, force)
		}
	}
}

// RefreshAll invalidates the cache for all accounts and enqueues all of them for fresh streaming.
func (qs *QuotaStreamer) RefreshAll() {
	qs.EnqueueExpired(true)
}

// workerLoop is executed by each worker goroutine in the worker pool.
func (qs *QuotaStreamer) workerLoop() {
	defer qs.wg.Done()

	for {
		select {
		case <-qs.ctx.Done():
			return
		case email, ok := <-qs.jobQueue:
			if !ok {
				return
			}
			qs.processJob(email)
		}
	}
}

// processJob performs the quota inspection for a single account.
func (qs *QuotaStreamer) processJob(email string) {
	clean := strings.ToLower(strings.TrimSpace(email))

	qs.mu.Lock()
	delete(qs.queued, clean)
	qs.fetching[clean] = true
	vault := qs.vault
	inspector := qs.inspector
	fetchFn := qs.FetchFn
	qs.mu.Unlock()

	var quota *AccountQuota
	var err error

	if fetchFn != nil {
		quota, err = fetchFn(vault, clean)
	} else if inspector != nil {
		quota, err = inspector.InspectAccountQuota(vault, clean)
	} else {
		quota, err = InspectAccountQuota(vault, clean)
	}

	qs.mu.Lock()
	delete(qs.fetching, clean)
	if err == nil && quota != nil {
		qs.quotas[clean] = quota
		delete(qs.errors, clean)
	} else if err != nil {
		qs.errors[clean] = err
	}
	ctx := qs.ctx
	qs.mu.Unlock()

	// Notify event listeners
	event := QuotaUpdateEvent{
		Email: clean,
		Quota: quota,
		Err:   err,
	}

	if ctx != nil && ctx.Err() != nil {
		return
	}

	select {
	case qs.events <- event:
	default:
		// Do not block worker if event channel is full
	}
}

// FormatWorkerStatus returns a status description for debug or logging
func (qs *QuotaStreamer) FormatWorkerStatus() string {
	qs.mu.RLock()
	defer qs.mu.RUnlock()
	return fmt.Sprintf("Workers: %d, Queued: %d, Active: %d, Cached: %d",
		qs.maxWorkers, len(qs.queued), len(qs.fetching), len(qs.quotas))
}

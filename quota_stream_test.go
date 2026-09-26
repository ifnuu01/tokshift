package main

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestQuotaStreamer_WorkerPoolConcurrency(t *testing.T) {
	vault := &Vault{
		Accounts: []Account{
			{Email: "acc1@example.com"},
			{Email: "acc2@example.com"},
			{Email: "acc3@example.com"},
			{Email: "acc4@example.com"},
			{Email: "acc5@example.com"},
			{Email: "acc6@example.com"},
			{Email: "acc7@example.com"},
			{Email: "acc8@example.com"},
			{Email: "acc9@example.com"},
		},
	}

	maxWorkers := 3
	cache := NewQuotaCache("")
	inspector := NewQuotaInspector(cache)
	streamer := NewQuotaStreamer(vault, inspector, maxWorkers)

	var currentActive int32
	var maxActiveSeen int32
	var totalCompleted int32

	streamer.FetchFn = func(v *Vault, email string) (*AccountQuota, error) {
		cur := atomic.AddInt32(&currentActive, 1)
		for {
			oldMax := atomic.LoadInt32(&maxActiveSeen)
			if cur <= oldMax || atomic.CompareAndSwapInt32(&maxActiveSeen, oldMax, cur) {
				break
			}
		}

		time.Sleep(30 * time.Millisecond)

		atomic.AddInt32(&currentActive, -1)
		atomic.AddInt32(&totalCompleted, 1)

		return &AccountQuota{
			Email:       email,
			LowestLimit: 90.0,
			LastChecked: time.Now(),
		}, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	streamer.Start(ctx)
	defer streamer.Stop()

	// Wait for all jobs to complete
	deadline := time.Now().Add(3 * time.Second)
	for atomic.LoadInt32(&totalCompleted) < int32(len(vault.Accounts)) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for workers: completed %d of %d", totalCompleted, len(vault.Accounts))
		}
		time.Sleep(10 * time.Millisecond)
	}

	seen := atomic.LoadInt32(&maxActiveSeen)
	if seen > int32(maxWorkers) {
		t.Errorf("expected max concurrent workers <= %d, but saw %d", maxWorkers, seen)
	}
	if seen == 0 {
		t.Errorf("expected at least 1 active worker, saw 0")
	}
}

func TestQuotaStreamer_StaleWhileRevalidate(t *testing.T) {
	cache := NewQuotaCache("")
	staleQuota := AccountQuota{
		Email:       "stale@example.com",
		LowestLimit: 35.0,
		LastChecked: time.Now().Add(-15 * time.Minute), // Expired (> 5m)
	}
	cache.Set(staleQuota)

	vault := &Vault{
		Accounts: []Account{
			{Email: "stale@example.com"},
		},
	}

	inspector := NewQuotaInspector(cache)
	streamer := NewQuotaStreamer(vault, inspector, 2)

	// Step 1: Stale data must be available in memory immediately (< 10ms)
	q, ok := streamer.GetQuota("stale@example.com")
	if !ok || q == nil {
		t.Fatalf("expected stale quota to be loaded immediately in memory, got nil")
	}
	if q.LowestLimit != 35.0 {
		t.Errorf("expected stale lowest limit 35.0, got %.1f", q.LowestLimit)
	}

	fetchStarted := make(chan struct{})
	fetchProceed := make(chan struct{})

	streamer.FetchFn = func(v *Vault, email string) (*AccountQuota, error) {
		close(fetchStarted)
		<-fetchProceed
		return &AccountQuota{
			Email:       email,
			LowestLimit: 88.0,
			LastChecked: time.Now(),
		}, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	streamer.Start(ctx)
	defer streamer.Stop()

	// Wait until fetch starts
	select {
	case <-fetchStarted:
	case <-time.After(1 * time.Second):
		t.Fatalf("timed out waiting for background fetch to start")
	}

	// Verify account is marked as fetching while in progress
	if !streamer.IsFetching("stale@example.com") {
		t.Errorf("expected IsFetching to be true while background worker is active")
	}

	// Allow fetch to finish
	close(fetchProceed)

	// Wait for QuotaUpdateEvent on event channel
	select {
	case ev := <-streamer.Events():
		if ev.Email != "stale@example.com" {
			t.Errorf("expected event for stale@example.com, got %s", ev.Email)
		}
		if ev.Quota == nil || ev.Quota.LowestLimit != 88.0 {
			t.Errorf("expected event quota lowest limit 88.0, got %+v", ev.Quota)
		}
	case <-time.After(1 * time.Second):
		t.Fatalf("timed out waiting for QuotaUpdateEvent")
	}

	// After event, in-memory quota must be fresh
	updated, ok := streamer.GetQuota("stale@example.com")
	if !ok || updated.LowestLimit != 88.0 {
		t.Errorf("expected updated quota 88.0, got %+v", updated)
	}
	if streamer.IsFetching("stale@example.com") {
		t.Errorf("expected IsFetching to be false after completion")
	}
}

func TestQuotaStreamer_ChannelEventStream(t *testing.T) {
	vault := &Vault{
		Accounts: []Account{
			{Email: "user1@example.com"},
			{Email: "user2@example.com"},
			{Email: "user3@example.com"},
		},
	}

	cache := NewQuotaCache("")
	inspector := NewQuotaInspector(cache)
	streamer := NewQuotaStreamer(vault, inspector, 3)

	streamer.FetchFn = func(v *Vault, email string) (*AccountQuota, error) {
		return &AccountQuota{
			Email:       email,
			LowestLimit: 95.0,
			LastChecked: time.Now(),
		}, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	streamer.Start(ctx)
	defer streamer.Stop()

	received := make(map[string]bool)
	timeout := time.After(2 * time.Second)

	for len(received) < 3 {
		select {
		case ev := <-streamer.Events():
			if ev.Err != nil {
				t.Fatalf("unexpected error event: %v", ev.Err)
			}
			received[ev.Email] = true
		case <-timeout:
			t.Fatalf("timed out waiting for events, only received %d of 3", len(received))
		}
	}

	for _, acc := range vault.Accounts {
		if !received[strings.ToLower(acc.Email)] {
			t.Errorf("did not receive event for %s", acc.Email)
		}
	}
}

func TestQuotaStreamer_RefreshAll(t *testing.T) {
	cache := NewQuotaCache("")
	freshQuota := AccountQuota{
		Email:       "active@example.com",
		LowestLimit: 50.0,
		LastChecked: time.Now(), // Fresh (< 5m)
	}
	cache.Set(freshQuota)

	vault := &Vault{
		Accounts: []Account{
			{Email: "active@example.com"},
		},
	}

	inspector := NewQuotaInspector(cache)
	streamer := NewQuotaStreamer(vault, inspector, 2)

	var fetchCalls int32
	streamer.FetchFn = func(v *Vault, email string) (*AccountQuota, error) {
		atomic.AddInt32(&fetchCalls, 1)
		return &AccountQuota{
			Email:       email,
			LowestLimit: 99.0,
			LastChecked: time.Now(),
		}, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Initial start with fresh cache: should NOT fetch because quota is not expired
	streamer.Start(ctx)
	defer streamer.Stop()

	time.Sleep(50 * time.Millisecond)
	if atomic.LoadInt32(&fetchCalls) != 0 {
		t.Errorf("expected 0 fetch calls for fresh unexpired quota, got %d", fetchCalls)
	}

	// Trigger RefreshAll()
	streamer.RefreshAll()

	// Must receive event with new quota
	select {
	case ev := <-streamer.Events():
		if ev.Quota.LowestLimit != 99.0 {
			t.Errorf("expected refreshed quota 99.0, got %.1f", ev.Quota.LowestLimit)
		}
	case <-time.After(1 * time.Second):
		t.Fatalf("timed out waiting for refreshed event")
	}

	if atomic.LoadInt32(&fetchCalls) != 1 {
		t.Errorf("expected exactly 1 fetch call after RefreshAll, got %d", fetchCalls)
	}
}

func TestQuotaStreamer_GracefulStop(t *testing.T) {
	vault := &Vault{
		Accounts: []Account{
			{Email: "worker@example.com"},
		},
	}

	streamer := NewQuotaStreamer(vault, nil, 2)
	streamer.FetchFn = func(v *Vault, email string) (*AccountQuota, error) {
		time.Sleep(100 * time.Millisecond)
		return &AccountQuota{Email: email}, nil
	}

	streamer.Start(context.Background())
	// Immediate stop
	streamer.Stop()

	// Enqueue after stop should return false
	if streamer.Enqueue("another@example.com", false) {
		t.Errorf("expected Enqueue to return false after Stop")
	}
}

func TestTUI_SpinnerFeedback(t *testing.T) {
	vault := &Vault{
		Accounts: []Account{
			{Email: "fetching@example.com", Source: "oauth"},
			{Email: "idle@example.com", Source: "ide"},
		},
	}

	fetchingMap := map[string]bool{
		"fetching@example.com": true,
	}

	// Test each spinner frame
	for frameIdx, expectedRune := range SpinnerFrames {
		out := RenderTUIDashboardWithSpinnerString(vault, "idle@example.com", 0, nil, "Testing Spinner", 100, fetchingMap, frameIdx)

		// Check that the spinner character is rendered
		if !strings.ContainsRune(out, expectedRune) {
			t.Errorf("frame %d: expected dashboard output to contain spinner rune %c, got:\n%s",
				frameIdx, expectedRune, out)
		}

		// Ensure layout borders │ are aligned and spinner is placed specifically on fetching account
		lines := strings.Split(out, "\n")
		var foundFetchingLine bool
		for lineNum, line := range lines {
			trimmed := strings.TrimRight(line, "\r")
			clean := StripANSI(trimmed)
			if strings.Contains(clean, "1.") && strings.Contains(clean, "fetching@example.com") {
				foundFetchingLine = true
				if !strings.ContainsRune(line, expectedRune) {
					t.Errorf("line %d: expected fetching account row to contain %c, got: %s", lineNum, expectedRune, clean)
				}
			}
			if strings.Contains(clean, "2.") && strings.Contains(clean, "idle@example.com") {
				if strings.ContainsRune(line, expectedRune) {
					t.Errorf("line %d: idle account row should not contain spinner %c, got: %s", lineNum, expectedRune, clean)
				}
			}
			if strings.HasPrefix(clean, "│") {
				if !strings.HasSuffix(strings.TrimSpace(clean), "│") {
					t.Errorf("line %d layout broken (missing closing border): %q", lineNum, clean)
				}
			}
		}
		if !foundFetchingLine {
			t.Errorf("frame %d: fetching account line not found in output", frameIdx)
		}
	}
}

func TestTUI_SpinnerFeedbackStackedView(t *testing.T) {
	vault := &Vault{
		Accounts: []Account{
			{Email: "fetching@example.com", Source: "oauth"},
		},
	}

	fetchingMap := map[string]bool{
		"fetching@example.com": true,
	}

	// Width 65 triggers stacked view
	out := RenderTUIDashboardWithSpinnerString(vault, "fetching@example.com", 0, nil, "", 65, fetchingMap, 0)

	if !strings.ContainsRune(out, '⠋') {
		t.Errorf("expected stacked view to contain spinner ⠋, got:\n%s", out)
	}
}

func TestQuotaStreamer_RaceCondition(t *testing.T) {
	vault := &Vault{
		Accounts: []Account{
			{Email: "race1@example.com"},
			{Email: "race2@example.com"},
			{Email: "race3@example.com"},
		},
	}

	streamer := NewQuotaStreamer(vault, nil, 3)
	streamer.FetchFn = func(v *Vault, email string) (*AccountQuota, error) {
		time.Sleep(5 * time.Millisecond)
		return &AccountQuota{
			Email:       email,
			LowestLimit: 80.0,
			LastChecked: time.Now(),
		}, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	streamer.Start(ctx)
	defer streamer.Stop()

	var wg sync.WaitGroup
	// 5 concurrent reader goroutines
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				_ = streamer.GetAllQuotas()
				_ = streamer.GetFetchingMap()
				_ = streamer.IsFetching("race1@example.com")
				_ = streamer.IsFetchingAny()
				time.Sleep(1 * time.Millisecond)
			}
		}()
	}

	// 2 concurrent reloader / enqueuer goroutines
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				streamer.RefreshAll()
				time.Sleep(5 * time.Millisecond)
			}
		}()
	}

	// Event consumer goroutine
	wg.Add(1)
	go func() {
		defer wg.Done()
		timeout := time.After(500 * time.Millisecond)
		for {
			select {
			case _, ok := <-streamer.Events():
				if !ok {
					return
				}
			case <-timeout:
				return
			}
		}
	}()

	wg.Wait()
}

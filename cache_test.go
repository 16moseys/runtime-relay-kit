package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPruneHTTPCacheDirTTLAndLRU(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()

	// Create expired file, oldest live file, middle live file, newest live file, and .stats.jsonl
	writeFile := func(name string, size int, age time.Duration) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, make([]byte, size), 0o644); err != nil {
			t.Fatal(err)
		}
		ts := now.Add(-age)
		if err := os.Chtimes(p, ts, ts); err != nil {
			t.Fatal(err)
		}
		return p
	}

	expired := writeFile("expired.bin", 100, 40*time.Minute)
	old1 := writeFile("old1.bin", 600, 20*time.Minute)
	mid := writeFile("mid.bin", 600, 10*time.Minute)
	newest := writeFile("newest.bin", 600, 1*time.Minute)
	stats := writeFile(".stats.jsonl", 50, 45*time.Minute)

	// TTL=30m removes expired; remaining 1800B > maxBytes 1500B -> evicts oldest until <= targetBytes 1000B (removes old1 and mid, keeps newest).
	removed := pruneHTTPCacheDir(dir, 30*time.Minute, 1500, 1000)
	if removed != 3 {
		t.Fatalf("expected 3 files removed (expired + old1 + mid), got %d", removed)
	}
	for _, gone := range []string{expired, old1, mid} {
		if _, err := os.Stat(gone); !os.IsNotExist(err) {
			t.Errorf("expected %s to be removed", gone)
		}
	}
	for _, keep := range []string{newest, stats} {
		if _, err := os.Stat(keep); err != nil {
			t.Errorf("expected %s to remain, err=%v", keep, err)
		}
	}
}

func TestDrainHTTPCacheStatsAndEnvGuard(t *testing.T) {
	dir := t.TempDir()
	statsPath := filepath.Join(dir, ".stats.jsonl")
	content := "{\"m\":1}\n{\"h\":1,\"b\":4096}\n{\"h\":1,\"b\":8192}\n"
	if err := os.WriteFile(statsPath, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	hits, misses, saved := drainHTTPCacheStats(dir)
	if hits != 2 || misses != 1 || saved != 12288 {
		t.Fatalf("unexpected stats: hits=%d misses=%d saved=%d", hits, misses, saved)
	}
	// Second drain should be empty
	hits2, misses2, saved2 := drainHTTPCacheStats(dir)
	if hits2 != 0 || misses2 != 0 || saved2 != 0 {
		t.Fatalf("expected drained stats to reset, got hits=%d misses=%d saved=%d", hits2, misses2, saved2)
	}
	if isAllowedJobEnvKey("SW_HTTP_CACHE_DIR") || isAllowedJobEnvKey("SW_HTTP_CACHE_DISABLE") {
		t.Fatalf("expected SW_HTTP_CACHE_* env keys to be blocked from job overrides")
	}
}

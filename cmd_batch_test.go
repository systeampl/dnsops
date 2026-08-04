package main

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"
	"time"
)

func TestMergeTargetsTrimsAndReadsInput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "targets.txt")
	if err := os.WriteFile(path, []byte("# comment\n second.example \n\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := mergeTargets([]string{" first.example "}, path)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"first.example", "second.example"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("mergeTargets() = %v, want %v", got, want)
	}
}

func TestRunTargetsPreservesOrderAndBoundsConcurrency(t *testing.T) {
	targets := []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j"}
	var active int32
	var peak int32
	got := runTargets(targets, time.Second, func(ctx context.Context, target string) string {
		current := atomic.AddInt32(&active, 1)
		for {
			old := atomic.LoadInt32(&peak)
			if current <= old || atomic.CompareAndSwapInt32(&peak, old, current) {
				break
			}
		}
		time.Sleep(time.Millisecond)
		atomic.AddInt32(&active, -1)
		return target
	})
	if !reflect.DeepEqual(got, targets) {
		t.Fatalf("runTargets() = %v, want %v", got, targets)
	}
	if peak > 8 {
		t.Fatalf("peak concurrency = %d, want <= 8", peak)
	}
}

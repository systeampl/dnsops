package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

func mergeTargets(args []string, inputPath string) ([]string, error) {
	out := make([]string, 0, len(args))
	for _, arg := range args {
		if target := strings.TrimSpace(arg); target != "" {
			out = append(out, target)
		}
	}
	if strings.TrimSpace(inputPath) == "" {
		if len(out) == 0 {
			return nil, fmt.Errorf("no targets found")
		}
		return out, nil
	}
	file, err := os.Open(inputPath)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	sc := bufio.NewScanner(file)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no targets found")
	}
	return out, nil
}

// runTargets executes a batch with bounded concurrency, a separate timeout
// for every target, and stable output ordering.
func runTargets[T any](targets []string, timeout time.Duration, run func(context.Context, string) T) []T {
	results := make([]T, len(targets))
	if len(targets) == 0 {
		return results
	}
	workerCount := min(len(targets), 8)
	jobs := make(chan int)
	var wg sync.WaitGroup
	for range workerCount {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				ctx := context.Background()
				cancel := func() {}
				if timeout > 0 {
					ctx, cancel = context.WithTimeout(ctx, timeout)
				}
				results[i] = run(ctx, targets[i])
				cancel()
			}
		}()
	}
	for i := range targets {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	return results
}

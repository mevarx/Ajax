package review

import (
	"context"
	"sync"
)

const workerWidth = 4

// inBatches bounds both active workers and the amount of uncollected output.
// Only the caller delivers results, in manifest order, and fixes batch membership.
func inBatches[T, R any](ctx context.Context, items []T, work func(context.Context, T) R, deliver func(R)) int {
	for start := 0; start < len(items); {
		if ctx.Err() != nil {
			return start
		}
		end := min(start+workerWidth, len(items))
		var results [workerWidth]R
		var wg sync.WaitGroup
		for i, item := range items[start:end] {
			wg.Go(func() { results[i] = work(ctx, item) })
		}
		wg.Wait()
		for _, result := range results[:end-start] {
			deliver(result)
		}
		start = end
	}
	return len(items)
}

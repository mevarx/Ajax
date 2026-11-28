package review

import (
	"context"
	"reflect"
	"sync/atomic"
	"testing"
	"time"
)

func TestBatchesRunInParallelAndCollectInInputOrder(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	input := []int{3, 1, 4, 2, 9, 7, 8}
	var got []int
	var first atomic.Int32
	ready := make(chan struct{})
	seen := inBatches(ctx, input, func(ctx context.Context, x int) int {
		if x <= 4 {
			if first.Add(1) == 4 {
				close(ready)
			}
			select {
			case <-ready:
			case <-ctx.Done():
			}
		}
		return x
	}, func(x int) { got = append(got, x) })
	if ctx.Err() != nil || seen != len(input) || !reflect.DeepEqual(got, input) {
		t.Fatalf("workers ran serially or collection changed order: %v, count %d (%v)", got, seen, ctx.Err())
	}
}

func TestBatchesDoNotStartAfterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	input := []int{0, 1, 2, 3, 4, 5}
	count := inBatches(ctx, input, func(_ context.Context, x int) int { return x }, func(_ int) { cancel() })
	if count != 4 {
		t.Fatalf("got %d reviewed paths; only the first in-flight batch should finish", count)
	}
}

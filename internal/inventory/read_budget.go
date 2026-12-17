package inventory

import (
	"context"
	"donghuang/internal/workload"
	"errors"
	"os"
)

type evidenceReader func(*os.Root, string, int64) ([]byte, error)

func chooseReader(readers []evidenceReader) evidenceReader {
	if len(readers) > 0 && readers[0] != nil {
		return readers[0]
	}
	return read
}

func dependencyReader(ctx context.Context, total *int64, warn func(string, string)) evidenceReader {
	local := int64(8 << 20)
	return func(root *os.Root, path string, max int64) ([]byte, error) {
		if err := workload.Checkpoint(ctx, "读取限定范围的应用依赖证据"); err != nil {
			return nil, err
		}
		if local <= 0 || *total <= 0 {
			warn("dependencies", "应用依赖读取达到单进程8MiB或本轮64MiB预算")
			return nil, errors.New("dependency evidence budget exceeded")
		}
		limit := min(max, min(local, *total))
		b, err := read(root, path, limit)
		used := int64(len(b))
		if err != nil && !os.IsNotExist(err) {
			// A bounded-read failure may already have read the entire allowance.
			used = limit
			warn("dependencies", "部分应用依赖元数据无法完整读取")
		}
		local -= used
		*total -= used
		return b, err
	}
}

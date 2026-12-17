package vuln

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func TestRollbackArrayLimits(t *testing.T) {
	for _, name := range []string{"findings", "sources", "coverage"} {
		for _, n := range []int{40000, 40001} {
			body := fmt.Sprintf(`{"version":1,"%s":[%s]}`, name, strings.TrimSuffix(strings.Repeat(`{"string":"[,]"},`, n), ","))
			for _, limit := range []int64{40000, 50000} {
				err := CheckHistory(context.Background(), strings.NewReader(body), int64(len(body)), limit)
				if (err != nil) != (int64(n) > limit) {
					t.Fatal(name, n, limit, err)
				}
			}
		}
	}
}

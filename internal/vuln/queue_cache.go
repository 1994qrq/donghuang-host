package vuln

import "time"

// Allow two extra complete scans for queue boundaries. Group count, quota and
// configured cadence are inputs; a host's finding count is not its AI queue.
func queueCacheAge(items, quota, minutes int) time.Duration {
	period := time.Duration(max(5, minutes))*time.Minute + 15*time.Minute
	rounds := int64((items+max(1, quota)-1)/max(1, quota) + 2)
	const horizon = time.Duration(1<<63 - 1)
	if rounds > int64(horizon/period) {
		return horizon
	}
	return max(48*time.Hour, time.Duration(rounds)*period)
}

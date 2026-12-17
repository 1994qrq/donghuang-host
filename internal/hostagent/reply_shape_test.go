package hostagent

import (
	"strings"
	"testing"
	"time"
)

func replyEvent(id, source, path string, status, bytes int, at time.Time) Event {
	return Event{ID: id, Time: at, Kind: "web_access", Source: source, Path: path, HTTPStatus: status, ReplyBytes: bytes, Protocol: "TCP"}
}

// The signature of a boolean probe: one page, one status, two sizes, and the
// size switching back and forth most of the time.
func TestAlternatingReplySizesAreReported(t *testing.T) {
	d := NewDetector(DefaultConfig())
	now := time.Now()
	var raised Event
	got := false
	for i := 0; i < 20; i++ {
		size := 1204
		if i%2 == 1 {
			size = 1188
		}
		ev, ok := d.observeReply(replyEvent(itoa(i), "203.0.113.30", "/product?id=1", 200, size, now), now)
		if ok {
			raised, got = ev, true
			break
		}
	}
	if !got {
		t.Fatal("alternating sizes were not reported")
	}
	if raised.Kind != "web_response_pattern" || raised.Pattern != "reply_length_oscillation" {
		t.Fatalf("raised = %+v", raised)
	}
	for _, want := range []string{"1204", "1188", "/product"} {
		if !strings.Contains(raised.Summary, want) {
			t.Fatalf("summary omits %q: %q", want, raised.Summary)
		}
	}
	// It must not claim the data leaked.
	for _, banned := range []string{"已泄露", "已读出", "已得手", "已入侵"} {
		if strings.Contains(raised.Summary+raised.Detail, banned) {
			t.Fatalf("claims success with %q", banned)
		}
	}
	if !strings.Contains(raised.Detail, "不能证明") {
		t.Fatalf("detail does not bound the claim: %q", raised.Detail)
	}
}

// A browser reloading the same page gets the same size every time.
func TestSteadyReplySizeIsNotReported(t *testing.T) {
	d := NewDetector(DefaultConfig())
	now := time.Now()
	for i := 0; i < 40; i++ {
		if _, ok := d.observeReply(replyEvent(itoa(i), "203.0.113.31", "/", 200, 5210, now), now); ok {
			t.Fatalf("a page that always returns the same size was reported at request %d", i)
		}
	}
}

// Two unrelated visitors' pages must not be stitched into one pattern.
func TestDifferentPathsAreCountedSeparately(t *testing.T) {
	d := NewDetector(DefaultConfig())
	now := time.Now()
	for i := 0; i < 6; i++ {
		// Six requests each of two sizes, on alternating paths: twelve requests,
		// twelve flips, but six per path — below the floor for each of them.
		size := 900
		if i%2 == 1 {
			size = 950
		}
		d.observeReply(replyEvent("a"+itoa(i), "203.0.113.32", "/a", 200, size, now), now)
		if ev, ok := d.observeReply(replyEvent("b"+itoa(i), "203.0.113.32", "/b", 200, size, now), now); ok {
			t.Fatalf("two pages were added together: %+v", ev)
		}
	}
}

// A page with many different sizes is just a page.
func TestManySizesAreNotABooleanPattern(t *testing.T) {
	d := NewDetector(DefaultConfig())
	now := time.Now()
	for i := 0; i < 40; i++ {
		if ev, ok := d.observeReply(replyEvent(itoa(i), "203.0.113.33", "/feed", 200, 1000+i*37, now), now); ok {
			t.Fatalf("a page that drifts in size was reported: %+v", ev)
		}
	}
}

// A change of status is a different conversation and restarts the pattern.
func TestStatusChangeRestartsThePattern(t *testing.T) {
	d := NewDetector(DefaultConfig())
	now := time.Now()
	for i := 0; i < 10; i++ {
		size := 500
		if i%2 == 1 {
			size = 510
		}
		d.observeReply(replyEvent(itoa(i), "203.0.113.34", "/x", 200, size, now), now)
	}
	if ev, ok := d.observeReply(replyEvent("err", "203.0.113.34", "/x", 302, 0, now), now); ok {
		t.Fatalf("a redirect with no size was reported: %+v", ev)
	}
}

// The same episode raises once, not once per request.
func TestReplyPatternAlertsOncePerWindow(t *testing.T) {
	d := NewDetector(DefaultConfig())
	now := time.Now()
	raised := 0
	for i := 0; i < 60; i++ {
		size := 1204
		if i%2 == 1 {
			size = 1188
		}
		if _, ok := d.observeReply(replyEvent(itoa(i), "203.0.113.35", "/p", 200, size, now), now); ok {
			raised++
		}
	}
	if raised != 1 {
		t.Fatalf("raised %d times in one episode", raised)
	}
}

// The access log is where the size comes from, so the parser has to keep it.
func TestAccessLogReplyBytesAreParsed(t *testing.T) {
	line := []byte(`203.0.113.36 - - [20/Nov/2026:10:00:00 +0800] "GET /product?id=1 HTTP/1.1" 200 1188 "https://example.test/" "sqlmap/1.8"`)
	ev, ok := parseWebLine(line, "combined", time.Now())
	if !ok {
		t.Fatal("line not parsed")
	}
	if ev.ReplyBytes != 1188 {
		t.Fatalf("reply bytes = %d, want 1188", ev.ReplyBytes)
	}
	// The user agent is what makes a tool obvious; the size is what makes it
	// visible when it is not.
	if ev.Pattern != "scanner_signature" {
		t.Fatalf("tool user agent not recognised: %q", ev.Pattern)
	}
}

// An API answering "ok" and "no session" flips between two tiny bodies all
// day. That is a status word, not a rendered answer, and the detector must not
// call it a blind injection — the owner's own mini-game client was banned on
// exactly this shape (4 and 16 bytes, twelve requests).
func TestStatusWordSizesAreNotABlindProbe(t *testing.T) {
	d := NewDetector(DefaultConfig())
	now := time.Now()
	for i := 0; i < 40; i++ {
		size := 4
		if i%3 == 0 {
			size = 16
		}
		ev, ok := d.observeReply(replyEvent(itoa(i), "203.0.113.31", "/business/prod/car_game/api/v1", 200, size, now), now)
		if ok {
			t.Fatalf("a 4/16-byte status word was reported as a blind probe: %s", ev.Summary)
		}
	}
}

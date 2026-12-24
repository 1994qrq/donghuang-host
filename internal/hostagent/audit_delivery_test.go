package hostagent

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestAuditDeliveryNeedsARecordNotJustRules(t *testing.T) {
	now := time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)
	active := AuditHealth{State: "active", Rules: 24}
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	for _, tc := range []struct {
		name   string
		intake auditIntake
		health AuditHealth
		want   string
	}{
		{"rules loaded, nothing ever arrived", auditIntake{followed: ago(auditDeliveryQuiet), connected: true}, active, auditDeliveryMissing},
		{"just started following", auditIntake{followed: ago(time.Minute), connected: true}, active, auditDeliveryWaiting},
		{"records are arriving", auditIntake{received: ago(time.Minute), followed: ago(time.Hour), connected: true}, active, auditDeliveryReceived},
		{"records stopped arriving", auditIntake{received: ago(auditDeliveryQuiet), followed: ago(time.Hour), connected: true}, active, auditDeliveryMissing},
		{"journal not followed", auditIntake{followed: ago(time.Hour)}, active, auditDeliveryUnknown},
		{"no usable rules to deliver from", auditIntake{followed: ago(time.Hour), connected: true}, AuditHealth{State: "stale", Rules: 24}, auditDeliveryUnknown},
		{"no rules loaded", auditIntake{followed: ago(time.Hour), connected: true}, AuditHealth{State: "active"}, auditDeliveryUnknown},
	} {
		got := tc.intake.delivery(tc.health, now)
		if got.State != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got.State, tc.want)
		}
		if (got.LastReceived != nil) == tc.intake.received.IsZero() {
			t.Errorf("%s: last_received does not match what was received", tc.name)
		}
		if tc.want == auditDeliveryMissing && !strings.Contains(got.Detail, "enable-audit") {
			t.Errorf("%s: no way forward offered: %q", tc.name, got.Detail)
		}
	}
}

func TestOnlyAuditRecordsProveAuditDelivery(t *testing.T) {
	c := DefaultConfig()
	a, err := New(c, t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC()
	feed := func(i int, fields map[string]string) {
		t.Helper()
		if err := a.Process(context.Background(), journalLine(i, at, "x", fields), at); err != nil {
			t.Fatal(err)
		}
	}
	// The process tracker and sshd reach the agent on hosts whose audit input
	// is closed; neither may stand in for an audit record.
	feed(1, map[string]string{"_TRANSPORT": "kernel"})
	feed(2, map[string]string{"_TRANSPORT": "syslog", "_COMM": "sshd"})
	if got := a.auditIntakeLocked(); !got.received.IsZero() {
		t.Fatalf("a non-audit record counted as audit delivery at %s", got.received)
	}
	// systemd's own record of a unit start is enough; it needs no rule match.
	feed(3, map[string]string{"_TRANSPORT": "audit", "_AUDIT_TYPE_NAME": "SERVICE_START"})
	if got := a.auditIntakeLocked(); !got.received.Equal(at) {
		t.Fatalf("audit record not counted: %+v", got)
	}
}

func TestOnlyALongBreakRestartsTheWaitForAuditRecords(t *testing.T) {
	a, err := New(DefaultConfig(), t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	a.CollectorState("connected", "")
	first := a.journalFollowedAt
	a.journalFollowedAt = first.Add(-time.Hour)
	a.CollectorState("connected", "")
	if !a.journalFollowedAt.Equal(first.Add(-time.Hour)) {
		t.Fatal("repeating the same state restarted the wait, so silence would never be reported")
	}
	a.CollectorState("error", "")
	a.CollectorState("connected", "")
	if !a.journalFollowedAt.Equal(first.Add(-time.Hour)) {
		t.Fatal("a follower that keeps coming back would never report silence")
	}
	a.CollectorState("error", "")
	a.journalLostAt = a.journalLostAt.Add(-2 * auditDeliveryBreak)
	a.CollectorState("connected", "")
	if a.journalFollowedAt.Before(first) {
		t.Fatal("a new follower was judged by the old one's silence")
	}
}

func TestSiteIsNotAuditedWhenRecordsNeverArrive(t *testing.T) {
	health := AuditHealth{State: "active", Rules: 24, WebReadback: true, WebRoots: []string{"/var/www/html"}}
	for _, tc := range []struct{ root, delivery, want string }{
		{"/var/www/html", auditDeliveryReceived, "kernel_verified"},
		{"/var/www/html", auditDeliveryWaiting, "awaiting_records"},
		{"/var/www/html", auditDeliveryUnknown, "awaiting_records"},
		{"/var/www/html", auditDeliveryMissing, "not_received"},
		{"/srv/other", auditDeliveryReceived, "unverified"},
		{"/srv/other", auditDeliveryMissing, "unverified"},
	} {
		if got := siteAuditState(health, AuditDelivery{State: tc.delivery}, tc.root); got != tc.want {
			t.Errorf("%s while delivery is %s: got %q, want %q", tc.root, tc.delivery, got, tc.want)
		}
	}
}

// The kernel records only processes started after auditing was switched on. A
// PHP worker older than that can write a back door into a directory whose rule
// was read back correctly, and no record will ever exist.
func TestSiteIsNotAuditedWhileItsProgramIsOlderThanRecording(t *testing.T) {
	health := AuditHealth{State: "active", Rules: 24, WebReadback: true, WebRoots: []string{"/var/www/html"}}
	received := AuditDelivery{State: auditDeliveryReceived}
	health.Unrecorded = []AuditUnrecorded{{Program: "mysqld", Processes: 1}, {Program: "node", Processes: 2}}
	if got := siteAuditState(health, received, "/var/www/html"); got != "kernel_verified" {
		t.Fatalf("programs that do not run site code changed the claim: %q", got)
	}
	health.Unrecorded = append(health.Unrecorded, AuditUnrecorded{Program: "php-fpm", Processes: 5, Site: true})
	if got := siteAuditState(health, received, "/var/www/html"); got != "older_processes" {
		t.Fatalf("an old PHP worker was reported as audited: %q", got)
	}
	if got := siteAuditState(health, AuditDelivery{State: auditDeliveryMissing}, "/var/www/html"); got != "not_received" {
		t.Fatalf("records that never arrive are the larger gap: %q", got)
	}
}

package hostagent

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

const sitePlugins = "/srv/site/wp-content/plugins/"

// installPlugin writes what a plugin upload writes: directories full of
// scripts, all by the same PHP process, within a minute or two.
func (f *auditFeed) installPlugin(name string, dirs, files int) (written int) {
	f.t.Helper()
	for d := range dirs {
		for i := range files {
			f.write(feedPHP, fmt.Sprintf("%s%s/src/part%c/Class%c%c.php", sitePlugins, name, 'A'+rune(d), 'A'+rune(i%26), 'a'+rune(i/26)))
			written++
		}
	}
	f.wait(time.Second)
	return written
}

func placeTotal(places []AlertPlace) (n int) {
	for _, p := range places {
		n += p.Count
	}
	return n
}

func (f *auditFeed) inbox(kind string) InboxGroup {
	f.t.Helper()
	f.a.mu.Lock()
	defer f.a.mu.Unlock()
	for _, g := range f.a.inboxLocked(f.at) {
		if g.Kind == kind {
			return g
		}
	}
	f.t.Fatalf("no pending matter of kind %s", kind)
	return InboxGroup{}
}

func TestScriptDroppedDuringAnInstallIsNamedEverywhere(t *testing.T) {
	f := newAuditFeed(t)
	const dropped = "/srv/site/wp-content/uploads/2026/12/avatar_small.php"
	written := f.installPlugin("shop", 12, 30)
	f.write(feedPHP, dropped)
	written += 1 + f.installPlugin("forms", 12, 30)
	f.wait(time.Minute)

	alerts := f.alerts("web_script_write")
	if len(alerts) != 1 {
		t.Fatalf("%d alerts for ten minutes of installing", len(alerts))
	}
	alert := alerts[0]
	if len(alert.Places) > maxAlertPlaces || placeTotal(alert.Places) != alert.Count || alert.Count != written {
		t.Fatalf("%d places stand for %d of %d changes (%d written)", len(alert.Places), placeTotal(alert.Places), alert.Count, written)
	}
	i := slices.IndexFunc(alert.Places, func(p AlertPlace) bool { return p.Path == dropped })
	if i < 0 || alert.Places[i].Scope != "" || alert.Places[i].Count != 1 {
		t.Fatalf("the dropped script lost its place: %+v", alert.Places)
	}
	if len(alert.Evidence) > 128 || !stringIn(alert.Evidence, alert.Places[i].Event) {
		t.Fatalf("its record was pushed out of the %d linked ones", len(alert.Evidence))
	}

	g := f.inbox("web_script_write")
	if g.Items[0].Text != dropped || g.Items[0].Count != 1 || g.Items[0].AlertID != alert.ID {
		t.Fatalf("the list does not start with the dropped script: %+v", g.Items)
	}
	if len(g.AlertIDs) != 1 || g.Count != written || len(g.Items) > maxInboxItems {
		t.Fatalf("one alert was counted as %d (%d changes, %d lines)", len(g.AlertIDs), g.Count, len(g.Items))
	}

	chat := Conversation{Refs: []ChatRef{{Kind: "alert", ID: alert.ID, Handle: "告警1"}}}
	f.a.mu.Lock()
	told, _ := json.Marshal(f.a.chatContextLocked(chat, newAliaser(nil, nil), f.at))
	offers := map[string]ChatAction{}
	f.a.evidenceRemediesLocked(chat, newAliaser(nil, nil), offers)
	f.a.mu.Unlock()
	if n := strings.Count(string(told), dropped); n < 2 {
		t.Fatalf("the assistant is told of it %d times, want the place and its record", n)
	}
	offered := false
	for _, offer := range offers {
		offered = offered || strings.Contains(fmt.Sprint(offer), dropped)
	}
	if !offered {
		t.Fatalf("no way to quarantine it among %d offers", len(offers))
	}
}

func TestPlacesOfManyAlertsKeepSingleFilesInTheList(t *testing.T) {
	f := newAuditFeed(t)
	f.write(feedPHP, "/srv/site/images/logo_old.php")
	for i := range 8 {
		f.wait(15 * time.Minute)
		f.installPlugin(fmt.Sprintf("weekly%c", 'a'+rune(i)), 4, 10)
	}
	g := f.inbox("web_script_write")
	listed := 0
	for _, it := range g.Items {
		listed += it.Count
		if !stringIn(g.AlertIDs, it.AlertID) {
			t.Fatalf("a line leads to no alert of this matter: %+v", it)
		}
	}
	if len(g.AlertIDs) < 8 || len(g.Items) > maxInboxItems || listed != g.Count {
		t.Fatalf("%d alerts, %d lines for %d of %d changes", len(g.AlertIDs), len(g.Items), listed, g.Count)
	}
	if g.Items[0].Text != "/srv/site/images/logo_old.php" {
		t.Fatalf("a single file gave way to directories: %+v", g.Items)
	}
}

func TestPlacesStayBoundedAndCountEverything(t *testing.T) {
	at := time.Date(2026, 12, 24, 8, 0, 0, 0, time.UTC)
	add := func(places []AlertPlace, p string) []AlertPlace {
		at = at.Add(time.Millisecond)
		return addPlaces(places, placesOf(Event{ID: "e" + at.Format("150405.000"), Kind: "web_script_write", Path: p, Time: at}), maxAlertPlaces)
	}
	lone := []string{"/srv/site/wp-content/uploads/a.php", "/srv/site/.well-known/b.php"}
	cases := map[string]func(i int) string{
		"one directory": func(i int) string { return fmt.Sprintf("/srv/site/cache/x%d.php", i) },
		"core update": func(i int) string {
			return []string{fmt.Sprintf("/srv/site/wp-admin/f%d.php", i), fmt.Sprintf("/srv/site/wp-includes/d%d/f%d.php", i%40, i), fmt.Sprintf("/srv/site/wp-root%d.php", i%9)}[i%3]
		},
		"forty plugins": func(i int) string { return fmt.Sprintf("%sp%d/inc/s%d/f%d.php", sitePlugins, i%40, i%7, i) },
	}
	for name, next := range cases {
		t.Run(name, func(t *testing.T) {
			var places []AlertPlace
			const n = 3000
			for i := range n {
				places = add(places, next(i))
				if i == n/3 || i == 2*n/3 {
					places = add(places, lone[(i/(n/3))%2])
				}
				if len(places) > maxAlertPlaces {
					t.Fatalf("%d places", len(places))
				}
			}
			if got := placeTotal(places); got != n+2 {
				t.Fatalf("%d of %d changes have a place", got, n+2)
			}
			for _, list := range [][]AlertPlace{places, shownPlaces(places, maxShownPlaces)} {
				named := 0
				for _, p := range list {
					if p.Scope == "" && slices.Contains(lone, p.Path) {
						named++
					}
				}
				if named != 2 {
					t.Fatalf("%d of 2 single files are named: %+v", named, list)
				}
			}
			if shown := shownPlaces(places, maxShownPlaces); len(shown) > maxShownPlaces || shown[0].Scope != "" || placeTotal(shown) != n+2 {
				t.Fatalf("the short form is wrong: %+v", shown)
			}
		})
	}
}

func TestPlaceTextSaysWhatItCovers(t *testing.T) {
	at := time.Now()
	for want, p := range map[string]AlertPlace{
		"/srv/site/a.php": {Path: "/srv/site/a.php", Last: at},
		"/srv/site/cache/ 里的多个文件，最近一个是 b.php":     {Path: "/srv/site/cache", Scope: placeFiles, Latest: "/srv/site/cache/b.php"},
		"/srv/site/ 及其子目录，最近一个是 cache/deep/b.php": {Path: "/srv/site", Scope: placeTree, Latest: "/srv/site/cache/deep/b.php"},
		"/ 及其子目录，最近一个是 srv/b.php":                 {Path: "/", Scope: placeTree, Latest: "/srv/b.php"},
	} {
		if got := p.text(); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}

// An alert saved by an earlier version has a count but no places. What was
// counted before must not be presented as if it had happened in the new ones.
func TestEarlierCountsWithoutAPlaceAreSaidToHaveNone(t *testing.T) {
	al := Alert{Kind: "web_script_write", Count: 40, Places: placesOf(Event{ID: "e", Kind: "web_script_write", Path: "/srv/site/a.php", Time: time.Now()})}
	rows := chatPlaces(al, newAliaser(nil, nil))
	if len(rows) != 2 || rows[1]["changes"] != 39 {
		t.Fatalf("the other 39 changes are not mentioned: %+v", rows)
	}
}

// Two files dropped side by side must not fall back into the wide directory
// that one of them alone stood out from.
func TestTwoFilesBesideEachOtherStandOutTogether(t *testing.T) {
	const uploads = "/srv/site/wp-content/uploads/2026/12"
	for limit, want := range map[int][]string{maxAlertPlaces: {uploads + "/two.php", uploads + "/one.php"}, 4: {uploads}} {
		at := time.Now()
		var places []AlertPlace
		add := func(p string) {
			at = at.Add(time.Second)
			places = addPlaces(places, placesOf(Event{ID: p, Kind: "web_script_write", Path: p, Time: at}), limit)
		}
		for i := range 400 {
			add(fmt.Sprintf("/srv/site/wp-content/%s/d%d/f%d.php", []string{"plugins/a", "themes/b", "upgrade/c", "languages"}[i%4], i%30, i))
			if i == 200 {
				add(uploads + "/one.php")
			}
			if i == 300 {
				add(uploads + "/two.php")
			}
		}
		shown := shownPlaces(places, maxShownPlaces)
		for i, p := range want {
			if shown[i].Path != p || shown[i].Count != 2/len(want) {
				t.Fatalf("limit %d: line %d is not %s: %+v", limit, i, p, shown)
			}
		}
		if placeTotal(shown) != 402 {
			t.Fatalf("%d of 402 changes have a place", placeTotal(shown))
		}
	}
}

package hostagent

import (
	"strings"
	"testing"
	"time"
)

// A site appears: the one look happens. The same site on the next beat does not
// start a second run — the owner's budget is spent where the answer is new.
func TestANewSiteGetsOneLookAndAnOldOneGetsNoSecond(t *testing.T) {
	c, model, _ := exploreSetup(t)
	a := c.a
	sites := []webSurface{{Server: "nginx", Names: []string{"shop.test"}, Root: "/www/wwwroot/shop", Config: "/etc/nginx/conf.d/shop.conf", Watched: true}}
	a.webSurfaces.Store(&sites)

	a.lookAtNewSites(time.Now())
	c.assessed()
	model.mu.Lock()
	calls := len(model.inputs)
	model.mu.Unlock()
	if calls == 0 {
		t.Fatal("a site seen for the first time was never looked at")
	}
	a.assessMu.Lock()
	if _, ok := a.assess.SitesAlreadyLookedAt["nginx:shop.test"]; !ok {
		a.assessMu.Unlock()
		t.Fatal("the site was not recorded as looked at")
	}
	a.assessMu.Unlock()

	a.lookAtNewSites(time.Now())
	a.lookAtNewSites(time.Now())
	model.mu.Lock()
	after := len(model.inputs)
	model.mu.Unlock()
	if after != calls {
		t.Fatalf("%d more model calls for a site already looked at", after-calls)
	}
}

// Two new sites in one beat are one run: the model sees the whole host, so a
// second identical survey would only produce the same answer twice.
func TestTwoNewSitesAreOneRun(t *testing.T) {
	c, model, _ := exploreSetup(t)
	sites := []webSurface{
		{Server: "nginx", Names: []string{"a.test"}, Root: "/www/a", Config: "/etc/nginx/conf.d/a.conf"},
		{Server: "nginx", Names: []string{"b.test"}, Root: "/www/b", Config: "/etc/nginx/conf.d/b.conf"},
	}
	sites[0].Watched, sites[1].Watched = true, true
	c.a.webSurfaces.Store(&sites)
	c.a.lookAtNewSites(time.Now())
	c.assessed()
	model.mu.Lock()
	calls := len(model.inputs)
	model.mu.Unlock()
	// One run is several rounds, but the second site must not add a run of its
	// own: the rounds of the whole run are bounded by the round budget.
	if calls > maxExploreRounds {
		t.Fatalf("%d model calls: each site started its own run", calls)
	}
	c.a.assessMu.Lock()
	_, first := c.a.assess.SitesAlreadyLookedAt["nginx:a.test"]
	_, second := c.a.assess.SitesAlreadyLookedAt["nginx:b.test"]
	c.a.assessMu.Unlock()
	if !first || !second {
		t.Fatal("not every new site was recorded")
	}
}

// With the model switched off nothing looks at the site, and that is said out
// loud: silence here would read as "the new site was fine".
func TestFirstLookThatCannotRunIsReported(t *testing.T) {
	a := &Agent{config: DefaultConfig()}
	sites := []webSurface{{Server: "nginx", Names: []string{"shop.test"}, Root: "/www/wwwroot/shop", Config: "/c.conf", Watched: true}}
	a.webSurfaces.Store(&sites)
	a.lookAtNewSites(time.Now())
	view := a.assessView.Load()
	if view == nil || !strings.Contains(view.Skipped, "shop") && !strings.Contains(view.Skipped, "巡检") {
		t.Fatalf("a skipped first look was not reported: %+v", view)
	}
	// The site keeps its one look: a configuration problem must not burn
	// through it or retry on every beat.
	a.assessMu.Lock()
	_, recorded := a.assess.SitesAlreadyLookedAt["nginx:shop.test"]
	a.assessMu.Unlock()
	if recorded {
		t.Fatal("a refused run recorded the site as looked at")
	}
}

// No site at all is not a reason to call the model.
func TestNoSitesNoRun(t *testing.T) {
	a := &Agent{config: DefaultConfig()}
	a.lookAtNewSites(time.Now())
	if view := a.assessView.Load(); view != nil && view.Skipped != "" {
		t.Fatalf("empty site map produced a note: %+v", view)
	}
}

// The key has to survive a re-parse of the same config and change only when
// the site really is a different one.
func TestSiteKeyIsStableAcrossReparses(t *testing.T) {
	one := webSurface{Server: "nginx", Names: []string{"Shop.Test"}, Root: "/www/shop", Config: "/a.conf"}
	two := webSurface{Server: "nginx", Names: []string{"shop.test"}, Root: "/www/shop2", Config: "/b.conf"}
	if siteKey(one) != siteKey(two) {
		t.Fatalf("a renamed file or moved root made a new site: %q vs %q", siteKey(one), siteKey(two))
	}
	named := webSurface{Server: "nginx", Names: []string{"a.test"}, Root: "/www/a"}
	renamed := webSurface{Server: "nginx", Names: []string{"b.test"}, Root: "/www/a"}
	if siteKey(named) == siteKey(renamed) {
		t.Fatal("two names on one root share a key")
	}
	rootOnly := webSurface{Server: "apache", Root: "/srv/site"}
	if siteKey(rootOnly) != "apache:/srv/site" {
		t.Fatalf("a site without a name is not keyed by its root: %q", siteKey(rootOnly))
	}
}

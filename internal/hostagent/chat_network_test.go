package hostagent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"donghuang/internal/inventory"
)

func listenerFixture() []inventory.Asset {
	assets := []inventory.Asset{}
	for i := 0; i < 65; i++ {
		assets = append(assets, inventory.Asset{ID: fmt.Sprintf("svc-%d", i), Port: uint16(10000 + i), Protocol: "tcp", Namespace: "host", BindScope: "all_interfaces"})
	}
	return append(assets,
		inventory.Asset{ID: "mysql-x", Port: 33060, Protocol: "tcp", Namespace: "host", BindScope: "all_interfaces", Processes: []inventory.Process{{PID: 123, Executable: "/opt/mysql/bin/mysqld", UID: "33"}}},
		inventory.Asset{ID: "mysql-main", Port: 35332, Protocol: "tcp", Namespace: "host", BindScope: "all_interfaces", Processes: []inventory.Process{{PID: 123, Executable: "/opt/mysql/bin/mysqld", UID: "33"}}})
}

func TestListenersPaginationAndNativeTargets(t *testing.T) {
	a, z := lookupAgent(t)
	a.inventory.Assets = listenerFixture()
	page, check := look(t, a, z, `{"tool":"listeners"}`)
	if page["total"] != 67 || page["returned"] != 60 || page["has_more"] != true || page["next_offset"] != 60 {
		t.Fatal("truncation hidden", page)
	}
	targets := map[string]ChatAction{}
	a.lookedNetworkTargets(check, targets)
	if len(targets) != 60 || targets["listener:mysql-x"].AssetID != "" {
		t.Fatal("omitted listener became an execution target", targets)
	}
	page, check = look(t, a, z, `{"tool":"listeners","port":33060}`)
	if page["matching"] != 1 || page["returned"] != 1 || page["has_more"] != false {
		t.Fatal("explicit port missed beyond page 60", page)
	}
	a.lookedNetworkTargets(check, targets)
	if targets["listener:mysql-x"].Port != 33060 || targets["listener:mysql-main"].Port != 0 {
		t.Fatal("observed target was not bound exactly", targets)
	}
	items := page["listeners"].([]map[string]any)
	if items[0]["program"] != "/opt/mysql/bin/mysqld" || items[0]["namespace"] != "host" {
		t.Fatal("owner identity missing", items)
	}
	page, _ = look(t, a, z, `{"tool":"listeners","offset":60,"count":4}`)
	if page["returned"] != 4 || page["next_offset"] != 64 || page["offset"] != 60 {
		t.Fatal(page)
	}
	check.Failed = true
	failedTargets := map[string]ChatAction{}
	a.lookedNetworkTargets(check, failedTargets)
	if len(failedTargets) != 0 {
		t.Fatal("failed check promoted")
	}
	check.Failed = false
	a.inventory.Assets[65].BindScope = "loopback"
	a.lookedNetworkTargets(check, failedTargets)
	if len(failedTargets) != 0 {
		t.Fatal("local-only listener offered as external restriction")
	}
	a.inventory.Assets[65].BindScope = "all_interfaces"
	a.inventory.Assets[65].Processes[0].Executable = "/usr/bin/docker-proxy"
	a.lookedNetworkTargets(check, failedTargets)
	if len(failedTargets) != 0 {
		t.Fatal("forwarded container listener offered as host INPUT target")
	}
	a.inventory.Assets[65].Processes[0].Executable = "/opt/mysql/bin/mysqld"
	a.inventory.CollectedAt = time.Now().Add(-10 * time.Minute)
	a.lookedNetworkTargets(check, failedTargets)
	if len(failedTargets) != 0 {
		t.Fatal("stale inventory promoted")
	}
	if r := parseChecks(json.RawMessage(`[{"tool":"listeners","offset":60,"port":35332,"count":2}]`)); len(r) != 1 || r[0].Offset != 60 || r[0].Port != 35332 {
		t.Fatal("request fields lost", r)
	}
}

func TestChatInvestigatedPortsBecomeExecutableWithoutRemedyController(t *testing.T) {
	c, model, _ := chatSetup(t, map[string]any{"title": "收紧数据库入口", "analysis": "已核查两个宿主监听，提供可确认的端口来源限制方案。", "suggestions": []map[string]any{
		{"title": "限制MySQL X", "action": map[string]any{"kind": "restrict_port", "target": "listener:mysql-x", "network_scope": "private", "permanent": true}},
		{"title": "限制MySQL主端口", "action": map[string]any{"kind": "restrict_port", "target": "listener:mysql-main", "network_scope": "private", "permanent": true}},
		{"title": "假目标", "action": map[string]any{"kind": "restrict_port", "target": "listener:invented"}},
		{"title": "后续建议", "action": nil},
	}})
	c.a.mu.Lock()
	c.a.inventory = inventory.Snapshot{CollectedAt: time.Now(), Assets: listenerFixture()}
	c.a.services = nil
	c.a.mu.Unlock()
	model.script = []string{`{"investigate":[{"tool":"listeners","port":33060},{"tool":"listeners","port":35332}]}`}
	code, raw := c.call("POST", "/api/v1/conversations", `{"kind":"host","question":"请关闭MySQL的33060和35332公网入口，保留内网，持续生效直到解除"}`)
	if code != 200 {
		t.Fatal(code, raw)
	}
	id := raw["id"].(string)
	raw = c.settled(id)
	var conv Conversation
	if err := json.Unmarshal([]byte(mustJSON(raw)), &conv); err != nil {
		t.Fatal(err)
	}
	last := conv.Messages[len(conv.Messages)-1]
	if last.Error != "" || len(last.Suggestions) != 4 {
		t.Fatal(last)
	}
	for i, port := range []uint16{33060, 35332} {
		action := last.Suggestions[i].Action
		if action == nil || action.Port != port || !action.Permanent || action.TTL != 0 || !slices.Equal(action.AllowedSources, privateSourcePreset()) {
			t.Fatal("proposal lost scope", action)
		}
	}
	if last.Suggestions[2].Action != nil || !strings.Contains(last.Suggestions[2].Detail, "未生成可执行方案") {
		t.Fatal("fabricated target silently accepted", last.Suggestions[2])
	}
	if len(c.a.state.PortRestrictions) != 0 || len(c.a.state.Actions) != 0 {
		t.Fatal("chat itself executed")
	}
	if code, _ := c.call("POST", "/api/v1/conversations/"+id+"/suggestions/"+last.Suggestions[3].ID, `{"status":"adopted"}`); code != 200 {
		t.Fatal(code)
	}
	if len(c.a.state.Actions) != 0 {
		t.Fatal("adoption executed")
	}
	if !strings.Contains(model.last(), `"network_scope"`) || !strings.Contains(model.last(), `listener:mysql-main`) {
		t.Fatal("capability never offered to model")
	}
	// Native executor uses a transaction runner here; real-kernel persistence
	// and packet behavior have a separate isolated Linux gate.
	a, runner, _ := portAgent(t)
	a.inventory = inventory.Snapshot{CollectedAt: time.Now(), Assets: listenerFixture()}
	a.chats = []Conversation{conv}
	for _, s := range last.Suggestions[:2] {
		r := requestForChatAction(*s.Action)
		r.ConversationID, r.SuggestionID = conv.ID, s.ID
		p := a.PreviewAction(r)
		if !p.Allowed || !p.Permanent || !slices.Equal(p.AllowedSources, mustCanonicalPrivate(t)) {
			t.Fatal(p)
		}
		if _, e := a.PerformAction(context.Background(), r, p.Revision, runner); e == nil {
			t.Fatal("no confirmation accepted")
		}
		r.Confirmed, r.PreviewToken = true, p.PreviewToken
		receipt, err := a.PerformAction(context.Background(), r, p.Revision, runner)
		if err != nil || receipt.Status != "applied" || !receipt.Permanent || receipt.Port != s.Action.Port || !slices.Equal(receipt.AllowedSources, mustCanonicalPrivate(t)) {
			t.Fatal(receipt, err)
		}
		x := a.suggestionExecutionLocked(conv.ID, s)
		if x.State != "active" || x.Recovery == nil || x.Recovery.Kind != "release_port" {
			t.Fatal("persistent recovery not offered", x)
		}
		lifecycleConfirm(t, a, *x.Recovery, runner)
		if x := a.suggestionExecutionLocked(conv.ID, s); x.State == "active" {
			t.Fatal("release still shows active", x)
		}
	}
}

func mustCanonicalPrivate(t *testing.T) []string {
	t.Helper()
	out, err := canonicalSources(privateSourcePreset())
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestChatNetworkOptionsRejectUnknownAndAmbiguousLifetime(t *testing.T) {
	targets := map[string]ChatAction{"listener:db": {AssetID: "db", Port: 3306, Protocol: "tcp"}}
	for _, raw := range []string{
		`{"kind":"restrict_port","target":"listener:db","network_scope":"internet"}`,
		`{"kind":"restrict_port","target":"listener:db","permanent":true,"ttl_seconds":600}`,
		`{"kind":"restrict_port","target":"listener:db","allowed_sources":["0.0.0.0/0"]}`,
		`{"kind":"limit_rate","target":"listener:db","permanent":true}`,
	} {
		reply, err := parseChatReply(`{"analysis":"方案","suggestions":[{"title":"限制","action":` + raw + `}]}`)
		if err != nil || len(reply.Suggestions) != 1 || reply.Suggestions[0].Action == nil {
			t.Fatal(reply, err)
		}
		if action, why := resolveChatProposal(*reply.Suggestions[0].Action, targets); action != nil || why == "" {
			t.Fatal("ambiguous action accepted", raw, action)
		}
	}
}

type firewallReadRunner struct {
	calls    []string
	full     string
	fullErr  error
	owned    string
	ownedErr error
}

func (r *firewallReadRunner) Run(ctx context.Context, args []string, _ string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cmd := strings.Join(args, " ")
	r.calls = append(r.calls, cmd)
	if cmd == "list ruleset" {
		return []byte(r.full), r.fullErr
	}
	if cmd == "list table inet "+nftTable {
		return []byte(r.owned), r.ownedErr
	}
	return nil, errors.New("unexpected command")
}
func TestChatFirewallPartialCoverageNeverMeansAbsent(t *testing.T) {
	a, z := lookupAgent(t)
	r := &firewallReadRunner{full: "incomplete output must be discarded", fullErr: errors.New("nft: Can't open socket to ipset."), owned: "table inet " + nftTable + " {\n comment \"" + nftOwner + "\"\n chain input { type filter hook input priority -5; policy accept; }\n}"}
	a.firewall = &Firewall{Runner: r}
	result, summary, err := a.checkFirewallContext(context.Background(), z)
	if err != nil || result["coverage"] != "partial" || result["scope"] != "owned_table" || !strings.Contains(summary, "部分") || strings.Contains(result["ruleset"].(string), "incomplete output") {
		t.Fatal(result, summary, err)
	}
	if !strings.Contains(result["ruleset_error"].(string), "ipset") {
		t.Fatal("error hidden", result)
	}
	r.owned = "table inet " + nftTable + " {\n comment \"somebody else\"\n}"
	if _, _, err := a.checkFirewallContext(context.Background(), z); err == nil {
		t.Fatal("unowned table trusted")
	}
	r.ownedErr = errors.New("permission denied")
	if _, _, err := a.checkFirewallContext(context.Background(), z); err == nil {
		t.Fatal("failed reads called empty")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	n := len(r.calls)
	if _, _, err := a.checkFirewallContext(ctx, z); err == nil || len(r.calls) != n {
		t.Fatal("cancellation ignored", err)
	}
	r.fullErr = nil
	r.full = strings.Repeat("# padding\n", 2000)
	if result, _, err := a.checkFirewallContext(context.Background(), z); err != nil || result["coverage"] != "partial" || result["truncated"] != true {
		t.Fatal(result, err)
	}
}

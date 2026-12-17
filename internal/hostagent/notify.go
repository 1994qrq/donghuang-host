package hostagent

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Notifications tell the owner about matters, not raw alerts: one message when
// a new matter needs attention, and one when the product itself acts. The
// webhook address is a secret (whoever holds it can post to the group), so
// channels live in an owner-only file and the address is never returned.

type NotifyChannel struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	URL     string `json:"url,omitempty"`
	Secret  string `json:"secret,omitempty"`
}

type NotifyResult struct {
	Time    time.Time `json:"time"`
	Channel string    `json:"channel"`
	Title   string    `json:"title"`
	OK      bool      `json:"ok"`
	Error   string    `json:"error,omitempty"`
}

type notifySeen struct {
	Risk string    `json:"risk"`
	At   time.Time `json:"at"`
	Last time.Time `json:"last"`
}

type notifyStore struct {
	Level    string                `json:"level"`
	Channels []NotifyChannel       `json:"channels"`
	Seen     map[string]notifySeen `json:"seen,omitempty"`
	Baseline bool                  `json:"baseline,omitempty"`
}

type notifier struct {
	mu     sync.Mutex
	store  notifyStore
	recent []NotifyResult
	sent   []time.Time
	client *http.Client
}

type notifyMessage struct {
	Risk    string    `json:"risk"`
	Title   string    `json:"title"`
	Explain string    `json:"explain"`
	Advice  string    `json:"advice"`
	Count   int       `json:"count"`
	Time    time.Time `json:"time"`
	Host    string    `json:"host"`
}

const (
	maxNotifyChannels   = 8
	maxNotifyPerHour    = 30
	notifyRepeatAfter   = 6 * time.Hour
	notifyForgetAfter   = 7 * 24 * time.Hour
	notifyCheckInterval = 20 * time.Second
)

var notifyTypes = map[string]string{"wecom": "企业微信机器人", "dingtalk": "钉钉机器人", "feishu": "飞书机器人", "webhook": "通用 Webhook"}
var notifyRisks = map[string]string{riskDanger: "需要马上看", riskAttention: "需要你确认"}

type notifyError string

func (e notifyError) Error() string { return string(e) }

func (a *Agent) notifyFile() string { return filepath.Join(filepath.Dir(a.path), "notify.json") }

func (a *Agent) loadNotify() {
	a.notify = &notifier{store: notifyStore{Level: riskDanger, Channels: []NotifyChannel{}, Seen: map[string]notifySeen{}}}
	// Redirects are refused: a webhook that moves must be re-entered by a person.
	a.notify.client = &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	b, err := readLimited(a.notifyFile(), 1<<20)
	if err != nil {
		return
	}
	var s notifyStore
	if json.Unmarshal(b, &s) != nil {
		return
	}
	if s.Level != riskAttention {
		s.Level = riskDanger
	}
	if s.Seen == nil {
		s.Seen = map[string]notifySeen{}
	}
	if s.Channels == nil {
		s.Channels = []NotifyChannel{}
	}
	a.notify.store = s
}

func (n *notifier) saveLocked(path string) error {
	b, err := json.Marshal(n.store)
	if err != nil {
		return err
	}
	if err = writeConfigBytes(path, b); err != nil {
		return configOperation("通知设置保存失败", err, false)
	}
	_ = os.Chmod(path, 0600)
	return nil
}

func validateChannel(c NotifyChannel) error {
	if !profileID.MatchString(c.ID) {
		return notifyError("通知渠道标识无效")
	}
	if notifyTypes[c.Type] == "" {
		return notifyError("不支持的通知渠道类型")
	}
	if name := strings.TrimSpace(c.Name); name == "" || len(name) > 64 {
		return notifyError("通知渠道需要 1-64 字节的名称")
	}
	u, err := url.Parse(c.URL)
	if err != nil || u.Host == "" || u.User != nil || len(c.URL) > 1024 || strings.ContainsAny(c.URL, " \r\n\t") {
		return notifyError("通知地址无效")
	}
	// Vendor robots are always HTTPS; only a self-hosted webhook may be plain.
	if u.Scheme != "https" && !(u.Scheme == "http" && c.Type == "webhook") {
		return notifyError("通知地址必须以 https:// 开头")
	}
	if len(c.Secret) > 256 || strings.ContainsAny(c.Secret, " \r\n\t") {
		return notifyError("加签密钥格式无效")
	}
	return nil
}

func urlHint(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "已设置"
	}
	tail := raw
	if len(tail) > 4 {
		tail = tail[len(tail)-4:]
	}
	return u.Host + " …" + tail
}

func notifyText(m notifyMessage, markdown bool) string {
	head := "【东皇钟】" + notifyRisks[m.Risk] + "：" + m.Title
	if notifyRisks[m.Risk] == "" {
		head = "【东皇钟】" + m.Title
	}
	lines := []string{head, "主机：" + m.Host}
	if markdown {
		lines = []string{"**" + head + "**", "> 主机：" + m.Host}
	}
	if m.Explain != "" {
		lines = append(lines, m.Explain)
	}
	if m.Advice != "" {
		lines = append(lines, "建议："+m.Advice)
	}
	tail := m.Time.Local().Format("01-02 15:04")
	if m.Count > 1 {
		tail = "共 " + strconv.Itoa(m.Count) + " 次 · 最近 " + tail
	}
	lines = append(lines, tail, "请打开控制台的「待处理」查看。")
	sep := "\n"
	if markdown {
		sep = "\n\n"
	}
	return strings.Join(lines, sep)
}

// notifyRequest builds the vendor-specific request for one message.
func notifyRequest(c NotifyChannel, m notifyMessage, now time.Time) (string, []byte, error) {
	target := c.URL
	var body any
	switch c.Type {
	case "wecom":
		body = map[string]any{"msgtype": "markdown", "markdown": map[string]string{"content": notifyText(m, true)}}
	case "dingtalk":
		if c.Secret != "" {
			ts := strconv.FormatInt(now.UnixMilli(), 10)
			mac := hmac.New(sha256.New, []byte(c.Secret))
			mac.Write([]byte(ts + "\n" + c.Secret))
			sep := "&"
			if !strings.Contains(target, "?") {
				sep = "?"
			}
			target += sep + "timestamp=" + ts + "&sign=" + url.QueryEscape(base64.StdEncoding.EncodeToString(mac.Sum(nil)))
		}
		body = map[string]any{"msgtype": "markdown", "markdown": map[string]string{"title": "东皇钟：" + m.Title, "text": notifyText(m, true)}}
	case "feishu":
		payload := map[string]any{"msg_type": "text", "content": map[string]string{"text": notifyText(m, false)}}
		if c.Secret != "" {
			ts := strconv.FormatInt(now.Unix(), 10)
			mac := hmac.New(sha256.New, []byte(ts+"\n"+c.Secret))
			payload["timestamp"], payload["sign"] = ts, base64.StdEncoding.EncodeToString(mac.Sum(nil))
		}
		body = payload
	default:
		body = map[string]any{"product": "donghuang", "text": notifyText(m, false), "matter": m}
	}
	b, err := json.Marshal(body)
	return target, b, err
}

// vendorError reads the robots' own error field: they answer 200 even when the
// message was refused (wrong keyword, bad signature, rate limit).
func vendorError(kind string, body []byte) string {
	var r struct {
		ErrCode int    `json:"errcode"`
		ErrMsg  string `json:"errmsg"`
		Code    int    `json:"code"`
		Msg     string `json:"msg"`
	}
	if json.Unmarshal(body, &r) != nil {
		return ""
	}
	switch kind {
	case "wecom", "dingtalk":
		if r.ErrCode != 0 {
			return fmt.Sprintf("对方拒绝：%d %s", r.ErrCode, clipRunes(r.ErrMsg, 80))
		}
	case "feishu":
		if r.Code != 0 {
			return fmt.Sprintf("对方拒绝：%d %s", r.Code, clipRunes(r.Msg, 80))
		}
	}
	return ""
}

func (n *notifier) deliver(ctx context.Context, c NotifyChannel, m notifyMessage) error {
	target, body, err := notifyRequest(c, m, time.Now())
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return notifyError("通知地址无效")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := n.client.Do(req)
	if err != nil {
		return notifyError("无法连接通知地址")
	}
	defer resp.Body.Close()
	reply, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return notifyError("通知地址返回 " + strconv.Itoa(resp.StatusCode))
	}
	if msg := vendorError(c.Type, reply); msg != "" {
		return notifyError(msg)
	}
	return nil
}

// send delivers one message to every enabled channel and records the outcome.
func (a *Agent) send(ctx context.Context, m notifyMessage, only string) []NotifyResult {
	n := a.notify
	n.mu.Lock()
	now := time.Now()
	kept := n.sent[:0]
	for _, t := range n.sent {
		if now.Sub(t) < time.Hour {
			kept = append(kept, t)
		}
	}
	n.sent = kept
	channels := []NotifyChannel{}
	for _, c := range n.store.Channels {
		if (only == "" && c.Enabled) || c.ID == only {
			channels = append(channels, c)
		}
	}
	limited := only == "" && len(n.sent) >= maxNotifyPerHour
	if !limited && len(channels) > 0 {
		n.sent = append(n.sent, now)
	}
	n.mu.Unlock()
	if m.Host == "" {
		m.Host, _ = os.Hostname()
	}
	results := []NotifyResult{}
	for _, c := range channels {
		r := NotifyResult{Time: time.Now().UTC(), Channel: c.ID, Title: m.Title, OK: true}
		var err error
		if limited {
			err = notifyError("一小时内通知过多，已暂停发送")
		} else {
			err = n.deliver(ctx, c, m)
		}
		if err != nil {
			r.OK, r.Error = false, err.Error()
		}
		results = append(results, r)
	}
	n.mu.Lock()
	n.recent = append(results, n.recent...)
	if len(n.recent) > 40 {
		n.recent = n.recent[:40]
	}
	n.mu.Unlock()
	return results
}

// notifyDue picks the matters to announce and updates what has been seen. The
// first pass after start-up only records the current matters, so enabling
// notifications does not replay everything already on the page.
func notifyDue(store *notifyStore, groups []InboxGroup, now time.Time) []InboxGroup {
	if store.Seen == nil {
		store.Seen = map[string]notifySeen{}
	}
	rank := map[string]int{riskDanger: 2, riskAttention: 1}
	due := []InboxGroup{}
	present := map[string]bool{}
	for _, g := range groups {
		if rank[g.Risk] == 0 {
			continue
		}
		present[g.ID] = true
		seen, known := store.Seen[g.ID]
		escalated := known && rank[g.Risk] > rank[seen.Risk]
		recurred := known && g.Last.After(seen.Last) && now.Sub(seen.At) >= notifyRepeatAfter
		// Last moves only when the activity was announced (or first recorded),
		// so activity during the quiet period is reported once it ends.
		if store.Baseline && rank[g.Risk] >= rank[store.Level] && (!known || escalated || recurred) {
			due = append(due, g)
			seen.At, seen.Last = now, g.Last
		}
		if !known || !store.Baseline {
			seen.At, seen.Last = now, g.Last
		}
		seen.Risk = g.Risk
		store.Seen[g.ID] = seen
	}
	for id, seen := range store.Seen {
		if !present[id] && now.Sub(seen.At) > notifyForgetAfter {
			delete(store.Seen, id)
		}
	}
	store.Baseline = true
	sort.SliceStable(due, func(i, j int) bool { return rank[due[i].Risk] > rank[due[j].Risk] })
	return due
}

func (a *Agent) notifyTick(ctx context.Context, now time.Time) {
	n := a.notify
	if n == nil {
		return
	}
	n.mu.Lock()
	enabled := false
	for _, c := range n.store.Channels {
		enabled = enabled || c.Enabled
	}
	if !enabled {
		// No channel: do not build the inbox, take the state lock or write files.
		// Future opt-in establishes a quiet baseline instead of replaying history.
		n.store.Baseline = false
		n.mu.Unlock()
		return
	}
	n.mu.Unlock()
	a.mu.Lock()
	replay := a.status.Replay
	groups := a.inboxLocked(now)
	a.mu.Unlock()
	if replay {
		return
	}
	n.mu.Lock()
	before, _ := json.Marshal(n.store.Seen)
	due := notifyDue(&n.store, groups, now)
	after, _ := json.Marshal(n.store.Seen)
	if !bytes.Equal(before, after) {
		_ = n.saveLocked(a.notifyFile())
	}
	n.mu.Unlock()
	for _, g := range due {
		a.send(ctx, notifyMessage{Risk: g.Risk, Title: g.Title, Explain: g.Explain, Advice: g.Advice, Count: g.Count, Time: g.Last}, "")
	}
}

// MonitorNotifications announces new matters until the context ends.
func (a *Agent) MonitorNotifications(ctx context.Context) {
	ticker := time.NewTicker(notifyCheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			a.notifyTick(ctx, now.UTC())
		}
	}
}

// announce sends a message about something the product itself did.
func (a *Agent) announce(title, explain, advice string) {
	go a.send(context.Background(), notifyMessage{Risk: riskDanger, Title: title, Explain: explain, Advice: advice, Count: 1, Time: time.Now()}, "")
}

type notifyChannelView struct {
	ID        string        `json:"id"`
	Type      string        `json:"type"`
	TypeName  string        `json:"type_name"`
	Name      string        `json:"name"`
	Enabled   bool          `json:"enabled"`
	URLHint   string        `json:"url_hint"`
	HasSecret bool          `json:"has_secret"`
	Last      *NotifyResult `json:"last,omitempty"`
}

func (a *Agent) notifyOverview() map[string]any {
	n := a.notify
	n.mu.Lock()
	defer n.mu.Unlock()
	views := []notifyChannelView{}
	for _, c := range n.store.Channels {
		v := notifyChannelView{ID: c.ID, Type: c.Type, TypeName: notifyTypes[c.Type], Name: c.Name, Enabled: c.Enabled, URLHint: urlHint(c.URL), HasSecret: c.Secret != ""}
		for i := range n.recent {
			if n.recent[i].Channel == c.ID {
				r := n.recent[i]
				v.Last = &r
				break
			}
		}
		views = append(views, v)
	}
	recent := append([]NotifyResult{}, n.recent...)
	return map[string]any{"level": n.store.Level, "channels": views, "recent": recent, "limit": maxNotifyChannels}
}

func (a *Agent) serveNotify(w http.ResponseWriter, r *http.Request, path string) bool {
	if path != "notify" && !strings.HasPrefix(path, "notify/") {
		return false
	}
	if r.Method == http.MethodGet && path == "notify" {
		writeAPI(w, a.notifyOverview())
		return true
	}
	a.mu.Lock()
	replay := a.status.Replay
	a.mu.Unlock()
	if replay {
		apiError(w, errors.New("离线回放不能修改通知设置"))
		return true
	}
	n := a.notify
	parts := strings.Split(path, "/")
	switch {
	case path == "notify/level" && r.Method == http.MethodPut:
		var body struct {
			Level string `json:"level"`
		}
		if err := decodeBody(w, r, &body); err != nil {
			apiError(w, err)
			return true
		}
		if body.Level != riskDanger && body.Level != riskAttention {
			apiError(w, notifyError("通知级别无效"))
			return true
		}
		n.mu.Lock()
		n.store.Level = body.Level
		err := n.saveLocked(a.notifyFile())
		n.mu.Unlock()
		if err != nil {
			apiError(w, err)
			return true
		}
	case len(parts) == 3 && parts[1] == "channels" && r.Method == http.MethodPut:
		var c NotifyChannel
		if err := decodeBody(w, r, &c); err != nil {
			apiError(w, err)
			return true
		}
		c.ID, c.Name, c.URL, c.Secret = parts[2], strings.TrimSpace(c.Name), strings.TrimSpace(c.URL), strings.TrimSpace(c.Secret)
		n.mu.Lock()
		index := -1
		for i := range n.store.Channels {
			if n.store.Channels[i].ID == c.ID {
				index = i
			}
		}
		if index >= 0 {
			// A blank address or key keeps the stored one: the form never
			// shows them, so it cannot send them back.
			if c.URL == "" {
				c.URL = n.store.Channels[index].URL
			}
			if c.Secret == "" {
				c.Secret = n.store.Channels[index].Secret
			}
		}
		err := validateChannel(c)
		if err == nil && index < 0 && len(n.store.Channels) >= maxNotifyChannels {
			err = notifyError("通知渠道已达上限")
		}
		if err == nil {
			if index >= 0 {
				n.store.Channels[index] = c
			} else {
				n.store.Channels = append(n.store.Channels, c)
			}
			err = n.saveLocked(a.notifyFile())
		}
		n.mu.Unlock()
		if err != nil {
			apiError(w, err)
			return true
		}
	case len(parts) == 3 && parts[1] == "channels" && r.Method == http.MethodDelete:
		n.mu.Lock()
		kept := []NotifyChannel{}
		for _, c := range n.store.Channels {
			if c.ID != parts[2] {
				kept = append(kept, c)
			}
		}
		n.store.Channels = kept
		err := n.saveLocked(a.notifyFile())
		n.mu.Unlock()
		if err != nil {
			apiError(w, err)
			return true
		}
	case len(parts) == 4 && parts[1] == "channels" && parts[3] == "test" && r.Method == http.MethodPost:
		host, _ := os.Hostname()
		results := a.send(r.Context(), notifyMessage{Title: "这是一条测试通知", Explain: "收到这条消息，说明通知渠道已经接通。以后出现需要你处理的事，会发到这里。", Count: 1, Time: time.Now(), Host: host}, parts[2])
		if len(results) == 0 {
			apiError(w, notifyError("通知渠道不存在"))
			return true
		}
		writeAPI(w, results[0])
		return true
	default:
		http.NotFound(w, r)
		return true
	}
	writeAPI(w, a.notifyOverview())
	return true
}

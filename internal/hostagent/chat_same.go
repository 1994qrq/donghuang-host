package hostagent

// Published only by the serialized chat writer after durable persistence (or
// startup recovery). No mutable Conversation, alias map or message slice escapes.
type inboxChatProjection struct {
	byAlert map[string]InboxChat
	state   string
	order   map[string]int
}

func (a *Agent) publishInboxChatsLocked() {
	p := &inboxChatProjection{byAlert: make(map[string]InboxChat), state: "available", order: make(map[string]int)}
	for order, c := range a.chats {
		if c.Subject.Kind != "alert" && c.Subject.Kind != "inbox" {
			continue
		}
		z := newAliaser(c.Aliases, nil)
		p.order[c.ID] = order
		view := InboxChat{ID: c.ID, Title: z.reveal(c.Title), Updated: c.Updated, Pending: c.Pending}
		for i := len(c.Messages) - 1; i >= 0; i-- {
			if m := c.Messages[i]; m.Role == "assistant" && m.Text != "" {
				view.Answer = clipAnswer(z.reveal(m.Text), 400)
				break
			}
		}
		for _, ref := range c.Refs {
			if ref.Kind != "alert" {
				continue
			}
			if old, exists := p.byAlert[ref.ID]; !exists || view.Updated.After(old.Updated) {
				p.byAlert[ref.ID] = view
			}
		}
	}
	a.inboxChatRead.Store(p)
}

func (a *Agent) inboxChatState() string {
	if p := a.inboxChatRead.Load(); p != nil {
		return p.state
	}
	return "loading"
}

// One matter, one conversation. Asking for an analysis of something that
// already has a conversation opens that conversation, whichever screen the
// request came from: the alert itself, the inbox matter that contains it, or
// a matter that has grown since. A second conversation about the same thing
// only hides the first one's answers and decisions.

// sameMatter reports whether a conversation is about what is being asked.
// Open questions about the whole server are each their own conversation.
func sameMatter(c Conversation, subject ChatRef, refs []ChatRef) bool {
	switch subject.Kind {
	case "vulnerability", "asset":
		return c.Subject.Kind == subject.Kind && c.Subject.ID == subject.ID
	case "alert", "inbox":
		if c.Subject.Kind != "alert" && c.Subject.Kind != "inbox" {
			return false
		}
		for _, mine := range c.Refs {
			for _, asked := range refs {
				if mine.Kind == "alert" && asked.Kind == "alert" && mine.ID == asked.ID {
					return true
				}
			}
		}
	}
	return false
}

// matchChatLocked finds the most recent conversation about a matter.
func (a *Agent) matchChatLocked(subject ChatRef, refs []ChatRef) int {
	best := -1
	for i, c := range a.chats {
		if !c.autonomous() && !c.ReadOnly && sameMatter(c, subject, refs) && (best < 0 || c.Updated.After(a.chats[best].Updated)) {
			best = i
		}
	}
	return best
}

// mergeRefs adds what a conversation does not yet refer to and reports how
// many alerts were new to it.
func mergeRefs(c *Conversation, refs []ChatRef) int {
	names := map[string]string{"alert": "告警", "asset": "资产", "vulnerability": "漏洞"}
	counts, have := map[string]int{}, map[string]bool{}
	for _, ref := range c.Refs {
		counts[ref.Kind]++
		have[ref.Kind+":"+ref.ID] = true
	}
	alerts := 0
	merged := append([]ChatRef{}, c.Refs...)
	for _, ref := range refs {
		if have[ref.Kind+":"+ref.ID] || len(merged) >= maxChatRefs {
			continue
		}
		have[ref.Kind+":"+ref.ID] = true
		counts[ref.Kind]++
		ref.Handle = names[ref.Kind] + itoa(counts[ref.Kind])
		merged = append(merged, ref)
		if ref.Kind == "alert" {
			alerts++
		}
	}
	c.Refs = merged
	return alerts
}

// duplicateChatsLocked lists the conversations that repeat a newer one about
// the same matter. One still waiting for its reply is left alone.
func (a *Agent) duplicateChatsLocked() []string {
	kept, out := []Conversation{}, []string{}
	order := append([]Conversation{}, a.chats...)
	// Newest first, so the latest conversation of a matter is the one kept.
	for i := 1; i < len(order); i++ {
		for j := i; j > 0 && order[j].Updated.After(order[j-1].Updated); j-- {
			order[j], order[j-1] = order[j-1], order[j]
		}
	}
	for _, c := range order {
		if c.autonomous() || c.ReadOnly {
			continue
		}
		repeated := false
		for _, k := range kept {
			if sameMatter(k, c.Subject, c.Refs) {
				repeated = true
				break
			}
		}
		if repeated && !c.Pending {
			out = append(out, c.ID)
			continue
		}
		kept = append(kept, c)
	}
	return out
}

// inboxChats gives each matter the conversation it already has, so the
// assistant's judgement can be read next to the matter instead of being
// looked for on another page.
func (a *Agent) inboxChats(groups []InboxGroup) {
	p := a.inboxChatRead.Load()
	if p == nil {
		return
	}
	for i := range groups {
		var best *InboxChat
		for _, id := range groups[i].AlertIDs {
			if c, ok := p.byAlert[id]; ok && (best == nil || c.Updated.After(best.Updated) || c.Updated.Equal(best.Updated) && p.order[c.ID] < p.order[best.ID]) {
				copy := c
				best = &copy
			}
		}
		groups[i].Chat = best
	}
}

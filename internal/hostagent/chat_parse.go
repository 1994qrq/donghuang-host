package hostagent

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"donghuang/internal/intelligence"
)

// A conversation reply is prose for a person, so near-JSON is repaired rather
// than rejected; whatever still fails to parse is reported with its position.

func repairJSON(s string) string     { return intelligence.RepairJSON(s) }
func jsonBody(content string) string { return intelligence.JSONBody(content) }

type looseSuggestion struct {
	Title    string          `json:"title"`
	Detail   string          `json:"detail"`
	Commands json.RawMessage `json:"commands"`
	Action   json.RawMessage `json:"action"`
	Repair   json.RawMessage `json:"repair_plan"`
}

// commandList accepts a list or a single string, one command per line.
func commandList(raw json.RawMessage) []string {
	var list []string
	if json.Unmarshal(raw, &list) != nil {
		var one string
		if json.Unmarshal(raw, &one) != nil {
			return nil
		}
		list = strings.Split(one, "\n")
	}
	out := []string{}
	for _, c := range list {
		c = strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(c), "$#"))
		if c != "" && len(out) < 8 {
			out = append(out, c)
		}
	}
	return out
}

func textOrList(raw json.RawMessage) string {
	var text string
	if json.Unmarshal(raw, &text) == nil {
		return text
	}
	var parts []string
	if json.Unmarshal(raw, &parts) == nil {
		return strings.Join(parts, "\n")
	}
	return ""
}

func parseChatReply(content string) (chatReply, error) {
	return parseChatReplyMode(content, false)
}
func parseChatReplyMode(content string, hostAuthorized bool) (chatReply, error) {
	body := jsonBody(content)
	if body == "" {
		return chatReply{}, intelligence.ErrOutputNoJSON
	}
	var loose struct {
		Title       string            `json:"title"`
		Analysis    json.RawMessage   `json:"analysis"`
		Suggestions []looseSuggestion `json:"suggestions"`
		Investigate json.RawMessage   `json:"investigate"`
	}
	err := json.Unmarshal([]byte(body), &loose)
	strictJSON := err == nil
	if err != nil {
		body = repairJSON(body)
		err = json.Unmarshal([]byte(body), &loose)
	}
	if err != nil {
		var syntax *json.SyntaxError
		if errors.As(err, &syntax) {
			return chatReply{}, fmt.Errorf("%w at byte %d", intelligence.ErrOutputJSON, syntax.Offset)
		}
		var fieldType *json.UnmarshalTypeError
		if errors.As(err, &fieldType) {
			return chatReply{}, fmt.Errorf("%w at byte %d", intelligence.ErrOutputSchema, fieldType.Offset)
		}
		return chatReply{}, intelligence.ErrOutputJSON
	}
	reply := chatReply{Title: loose.Title, Analysis: textOrList(loose.Analysis), Investigate: parseChecks(loose.Investigate)}
	if strings.TrimSpace(reply.Analysis) == "" && len(reply.Investigate) == 0 {
		return chatReply{}, intelligence.ErrOutputIncomplete
	}
	for _, s := range loose.Suggestions {
		item := chatReplySuggestion{Title: s.Title, Detail: s.Detail, Commands: commandList(s.Commands)}
		hasRepair := len(s.Repair) > 0 && strings.TrimSpace(string(s.Repair)) != "null" && strings.TrimSpace(string(s.Repair)) != "{}"
		if hasRepair && !strictJSON {
			return chatReply{}, intelligence.ErrOutputSchema
		}
		if strictJSON && len(s.Repair) > 0 && len(s.Repair) < 1<<20 {
			var plan RepairPlan
			if json.Unmarshal(s.Repair, &plan) == nil {
				plan = normalizeRepairPlan(plan)
				if validRepairPlanShape(plan) || hostAuthorized && validHostRepairDraftShape(plan) {
					item.Repair = &plan
				} else if hasRepair {
					return chatReply{}, intelligence.ErrOutputSchema
				}
			} else if hasRepair {
				return chatReply{}, intelligence.ErrOutputSchema
			}
		}
		var action chatReplyAction
		// Legacy models sometimes write "无" instead of null for plain advice.
		// Structured action objects, however, must not silently lose options.
		if raw := strings.TrimSpace(string(s.Action)); strings.HasPrefix(raw, "{") && raw != "{}" {
			decoder := json.NewDecoder(strings.NewReader(string(s.Action)))
			decoder.DisallowUnknownFields()
			if decoder.Decode(&action) != nil || action.Kind == "" {
				action.Invalid = "模型提交的动作字段无效，未静默忽略来源或期限选项"
			}
			item.Action = &action
		}
		reply.Suggestions = append(reply.Suggestions, item)
	}
	return reply, nil
}

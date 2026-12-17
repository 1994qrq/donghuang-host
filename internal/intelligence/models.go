package intelligence

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// ModelsURL retains the legacy complete Chat endpoint contract.
func ModelsURL(endpoint string) (string, error) {
	return ModelListEndpoint(endpoint, "")
}

func ListModels(ctx context.Context, client *http.Client, p Provider) ([]string, error) {
	catalog, err := ListModelCatalog(ctx, client, p)
	return catalog.Models, err
}

type ModelCatalog struct {
	Models    []string                       `json:"models"`
	Reasoning map[string]ReasoningCapability `json:"reasoning,omitempty"`
	Truncated bool                           `json:"truncated"`
	Requests  int                            `json:"requests"`
}

// Pagination follows IDs on the original endpoint, never response-supplied
// URLs. All pages share the same time, size, count and request budgets.
func ListModelCatalog(ctx context.Context, client *http.Client, p Provider) (ModelCatalog, error) {
	result := ModelCatalog{Models: []string{}}
	protocol, err := EffectiveProtocol(p.Protocol)
	if err != nil {
		return result, err
	}
	target, err := ModelListEndpoint(p.Endpoint, p.Protocol)
	if err != nil {
		return result, err
	}
	if client == nil {
		return result, errors.New("provider client missing")
	}
	timeout := p.TimeoutMS
	if timeout < 1000 {
		timeout = 15000
	}
	timeout = min(timeout, 30000)
	ctx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Millisecond)
	defer cancel()
	bounded := *client
	bounded.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	seen := map[string]bool{}
	last := ""
	for page := 0; page < 3; page++ {
		if page > 0 && (p.Retry != nil || p.Budget != nil) && !p.reserveCompatibilityRetry() {
			result.Truncated = true
			break
		}
		u, _ := url.Parse(target)
		if protocol == ProtocolAnthropic {
			query := u.Query()
			query.Set("limit", "100")
			if last != "" {
				query.Set("after_id", last)
			}
			u.RawQuery = query.Encode()
		}
		req, requestErr := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if requestErr != nil {
			return result, errors.New("provider URL invalid")
		}
		req.Header = protocolHeaders(protocol, p.Key())
		result.Requests++
		resp, requestErr := bounded.Do(req)
		if requestErr != nil {
			if ctx.Err() != nil {
				if errors.Is(ctx.Err(), context.DeadlineExceeded) {
					return result, fmt.Errorf("模型列表请求超时，请检查接口或稍后重试：%w", ctx.Err())
				}
				return result, fmt.Errorf("模型列表请求已取消：%w", ctx.Err())
			}
			return result, errors.New("provider connection failed")
		}
		b, readErr := io.ReadAll(io.LimitReader(resp.Body, 256<<10+1))
		resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed {
			return result, errors.New("服务商未提供模型列表；可以直接填写模型名并测试连接")
		}
		if resp.StatusCode != http.StatusOK {
			return result, providerResponseError(resp.StatusCode, nil)
		}
		if readErr != nil || len(b) > 256<<10 {
			return result, errors.New("provider body invalid")
		}
		var list struct {
			Data    []catalogModel `json:"data"`
			HasMore bool           `json:"has_more"`
			LastID  string         `json:"last_id"`
		}
		if json.Unmarshal(b, &list) != nil || list.Data == nil {
			return result, errors.New("模型列表格式无效；可以直接填写模型名")
		}
		for _, model := range list.Data {
			id := strings.TrimSpace(model.ID)
			if id != "" && len(id) <= 160 && !seen[id] {
				seen[id] = true
				if len(result.Models) < 300 {
					result.Models = append(result.Models, id)
					if capability, ok := model.reasoning(protocol); ok {
						if result.Reasoning == nil {
							result.Reasoning = map[string]ReasoningCapability{}
						}
						result.Reasoning[id] = capability
					}
				} else {
					result.Truncated = true
				}
			}
		}
		if !list.HasMore {
			break
		}
		if protocol != ProtocolAnthropic || len(result.Models) >= 300 || page == 2 {
			result.Truncated = true
			break
		}
		if list.LastID == "" || list.LastID == last || len(list.LastID) > 200 || len(list.Data) == 0 {
			return result, errors.New("模型列表分页未向前推进；可以直接填写模型名")
		}
		last = list.LastID
	}
	sort.Strings(result.Models)
	return result, nil
}

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// AttributeSource reads subject attributes (F2).
type AttributeSource interface {
	Attributes(ctx context.Context, entityType, entityID string, names []string) (map[string]any, error)
}

// ExpiringSource also reports when each value stops being valid (F2 expires_at). The PDP caps
// the decision ttl at the earliest one.
type ExpiringSource interface {
	AttributesUntil(ctx context.Context, entityType, entityID string, names []string) (map[string]any, map[string]time.Time, error)
}

// PIPClient calls F2 POST /pip/v1/attributes.
type PIPClient struct {
	URL  string
	HTTP *http.Client
}

// Attributes implements AttributeSource. Missing values are left out.
func (c *PIPClient) Attributes(ctx context.Context, et, id string, names []string) (map[string]any, error) {
	m, _, err := c.AttributesUntil(ctx, et, id, names)
	return m, err
}

// AttributesUntil implements ExpiringSource.
func (c *PIPClient) AttributesUntil(ctx context.Context, et, id string, names []string) (map[string]any, map[string]time.Time, error) {
	body, _ := json.Marshal(map[string]any{"entities": []any{map[string]any{"type": et, "id": id}}, "names": names})
	//nolint:gosec // the PIP URL is the operator's configuration; the request only fills the JSON body
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.URL, "/")+"/pip/v1/attributes", bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := c.HTTP.Do(req) //nolint:gosec // see above
	if err != nil {
		return nil, nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("F2 status %d", res.StatusCode)
	}
	var out struct {
		Values []struct {
			Name      string     `json:"name"`
			Value     any        `json:"value"`
			ExpiresAt *time.Time `json:"expires_at"`
		} `json:"values"`
	}
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		return nil, nil, err
	}
	m := map[string]any{}
	until := map[string]time.Time{}
	for _, v := range out.Values {
		m[v.Name] = v.Value
		if v.ExpiresAt != nil {
			until[v.Name] = *v.ExpiresAt
		}
	}
	return m, until, nil
}

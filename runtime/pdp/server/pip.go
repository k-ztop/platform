package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// AttributeSource reads subject attributes (F2).
type AttributeSource interface {
	Attributes(ctx context.Context, entityType, entityID string, names []string) (map[string]any, error)
}

// PIPClient calls F2 POST /pip/v1/attributes.
type PIPClient struct {
	URL  string
	HTTP *http.Client
}

// Attributes implements AttributeSource. Missing values are left out.
func (c *PIPClient) Attributes(ctx context.Context, et, id string, names []string) (map[string]any, error) {
	body, _ := json.Marshal(map[string]any{"entities": []any{map[string]any{"type": et, "id": id}}, "names": names})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.URL, "/")+"/pip/v1/attributes", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("F2 status %d", res.StatusCode)
	}
	var out struct {
		Values []struct {
			Name  string `json:"name"`
			Value any    `json:"value"`
		} `json:"values"`
	}
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		return nil, err
	}
	m := map[string]any{}
	for _, v := range out.Values {
		m[v.Name] = v.Value
	}
	return m, nil
}

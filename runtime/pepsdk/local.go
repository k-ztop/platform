// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-21
// Purpose: Receives F5 commands from the local PEP Agent: reevaluate drops the target's cached decisions and notes its context revision.

package pepsdk

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Command is an F5 command the local PEP Agent hands to the application (its local command
// path, GET /pep/v1/local/commands).
type Command struct {
	ID         string `json:"command_id"`
	Type       string `json:"type"` // reevaluate, revoke_session, block_subject, quarantine_device
	TargetType string `json:"target_type"`
	TargetID   string `json:"target_id"`
	ControlID  string `json:"control_id,omitempty"`
	// ControlRevision and EffectExpiresAt: the control in force and the end of a lease, for an
	// application that keeps its own control (block_subject until then, release_control lifts it).
	ControlRevision int64          `json:"control_revision,omitempty"`
	EffectExpiresAt time.Time      `json:"effect_expires_at,omitzero"`
	ExpiresAt       time.Time      `json:"expires_at,omitzero"`
	Params          map[string]any `json:"params,omitempty"`
}

// ContextRevision is the target's context revision a reevaluate command names
// (params.context_revision), 0 when it names none.
func (c Command) ContextRevision() int64 {
	switch v := c.Params["context_revision"].(type) {
	case float64:
		return int64(v)
	case json.Number:
		n, _ := v.Int64()
		return n
	}
	return 0
}

// CommandResult is the application's answer; the agent's F5 ack waits for it.
type CommandResult struct {
	OK        bool
	ErrorCode string // unknown_session, ... (pep_ack.v1 error_code)
	Detail    string
	Ended     int // sessions the application ended
}

// ListenConfig says where the local PEP Agent is and what the application does with commands.
type ListenConfig struct {
	// Agent is the PEP Agent's loopback base URL, e.g. http://127.0.0.1:8280 (the same as PDP
	// when the application asks the agent).
	Agent string
	// App names the application to the agent (1-64 characters).
	App  string
	HTTP *http.Client // nil = http.DefaultClient
	// OnReevaluate is called after the target's cached decisions were dropped and its context
	// revision noted: the context of a user, service, device or session changed (a risk score,
	// a CAEP signal). An application with long-lived connections asks again for them here. Optional.
	OnReevaluate func(ctx context.Context, cmd Command)
	// Ends lists the session-ending commands the application takes (revoke_session,
	// block_subject, quarantine_device); OnCommand ends its sessions and answers. The target's
	// cached decisions are dropped first. Without Ends only reevaluate is taken. release_control
	// may be listed too by an application that keeps its own control: OnCommand lifts it.
	Ends      []string
	OnCommand func(ctx context.Context, cmd Command) CommandResult
	// Wait is the long-poll time (default 5 s, the agent keeps at most 8 s).
	Wait time.Duration
	// LocalToken is the agent's local application secret, sent as Authorization Bearer on the
	// local paths: an installed agent (-local-token-file) refuses them without it (401). The
	// installer gives it to its samples as a credential (ZTOP_PEP_LOCAL_TOKEN_FILE); "" = none.
	LocalToken string
}

// localAuth adds the local application secret to a request on the agent's local paths.
func localAuth(cfg ListenConfig, req *http.Request) {
	if cfg.LocalToken != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.LocalToken)
	}
}

// Listen takes F5 commands from the local PEP Agent until ctx ends: reevaluate drops the
// target's cached decisions (Invalidate) after noting params.context_revision
// (NoteContextRevision), so a permit read on the old context is neither served from the cache
// nor cached when it comes late; then OnReevaluate is called and the agent is answered ok.
// The agent's F5 ack waits for that answer. When ctx ends Listen tells the agent it stopped and
// returns ctx.Err(). An agent that does not hand reevaluate to applications (an older one)
// simply sends none; the cache then lives until its ttl, as before.
func (c *Client) Listen(ctx context.Context, cfg ListenConfig) error {
	if cfg.Agent == "" || cfg.App == "" || len(cfg.App) > 64 {
		return errors.New("listen: agent URL and app name (1-64 characters) are required")
	}
	if cfg.HTTP == nil {
		cfg.HTTP = http.DefaultClient
	}
	switch {
	case cfg.Wait == 0:
		cfg.Wait = 5 * time.Second
	case cfg.Wait < time.Second:
		cfg.Wait = time.Second // whole seconds: a shorter wait would poll without pause
	}
	base := strings.TrimRight(cfg.Agent, "/")
	caps := append([]string{"reevaluate"}, cfg.Ends...)
	poll := fmt.Sprintf("%s/pep/v1/local/commands?app=%s&caps=%s&wait=%d", base, url.QueryEscape(cfg.App),
		url.QueryEscape(strings.Join(caps, ",")), int(cfg.Wait/time.Second))
	defer leave(cfg, base)
	for {
		cmds, err := pollCommands(ctx, cfg, poll)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil { // the agent restarts or is not there yet: try again shortly
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(2 * time.Second):
			}
			continue
		}
		for _, cmd := range cmds {
			r := c.HandleCommand(ctx, cfg, cmd)
			answer(ctx, cfg, base, cmd.ID, r)
		}
	}
}

// HandleCommand carries out one command as Listen does and returns the answer (for an
// application that takes commands another way).
func (c *Client) HandleCommand(ctx context.Context, cfg ListenConfig, cmd Command) CommandResult {
	switch cmd.Type {
	case "reevaluate":
		if rev := cmd.ContextRevision(); rev > 0 {
			c.NoteContextRevision(cmd.TargetType, cmd.TargetID, rev)
		}
		n := c.Invalidate(cmd.TargetType, cmd.TargetID)
		if cfg.OnReevaluate != nil {
			cfg.OnReevaluate(ctx, cmd)
		}
		return CommandResult{OK: true, Detail: fmt.Sprintf("dropped %d cached decisions of %s/%s", n, cmd.TargetType, cmd.TargetID)}
	case "revoke_session", "block_subject", "quarantine_device":
		c.Invalidate(cmd.TargetType, cmd.TargetID)
		if cfg.OnCommand == nil {
			return CommandResult{OK: true, Detail: "cached decisions dropped"}
		}
		return cfg.OnCommand(ctx, cmd)
	case "release_control":
		if cfg.OnCommand == nil {
			return CommandResult{OK: true, Detail: "no control kept here"}
		}
		return cfg.OnCommand(ctx, cmd)
	}
	return CommandResult{ErrorCode: "unsupported_capability", Detail: "the application does not take " + cmd.Type}
}

func pollCommands(ctx context.Context, cfg ListenConfig, poll string) ([]Command, error) {
	pctx, cancel := context.WithTimeout(ctx, cfg.Wait+5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(pctx, http.MethodGet, poll, nil)
	if err != nil {
		return nil, err
	}
	localAuth(cfg, req)
	res, err := cfg.HTTP.Do(req) //nolint:gosec // the agent URL is the application's configuration
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, errors.New("local command path: " + res.Status)
	}
	var b struct {
		Commands []Command `json:"commands"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&b); err != nil {
		return nil, err
	}
	return b.Commands, nil
}

func answer(ctx context.Context, cfg ListenConfig, base, id string, r CommandResult) {
	body, _ := json.Marshal(map[string]any{"app": cfg.App, "ok": r.OK, "error_code": r.ErrorCode, "detail": r.Detail, "ended": r.Ended})
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(actx, http.MethodPost, base+"/pep/v1/local/commands/"+url.PathEscape(id)+"/result", bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	localAuth(cfg, req)
	if res, err := cfg.HTTP.Do(req); err == nil { //nolint:gosec // the agent URL is the application's configuration
		_ = res.Body.Close()
	}
}

// leave tells the agent not to wait for this application any more.
func leave(cfg ListenConfig, base string) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, base+"/pep/v1/local/apps/"+url.PathEscape(cfg.App), nil)
	if err != nil {
		return
	}
	localAuth(cfg, req)
	if res, err := cfg.HTTP.Do(req); err == nil { //nolint:gosec // the agent URL is the application's configuration
		_ = res.Body.Close()
	}
}

// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Created: 2026-11-27
// Purpose: Tells the PIP of an approved revoke_session so its SSF transmitter sends session-revoked.

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"
)

// SessionRevokedPath is the PIP's component-only path for ended sessions.
const SessionRevokedPath = "/context/v1/session-revocations"

// SessionRevokedToPIP returns a Config.SessionRevoked that posts {request_id, session_id} to the
// PIP (pipURL, the PDP's client certificate in hc). A failure is logged: the session still ends
// at the PEPs (F5), only the external receivers are not told.
func SessionRevokedToPIP(pipURL string, hc *http.Client, log *slog.Logger) func(requestID, session string) {
	return func(requestID, session string) {
		body, _ := json.Marshal(map[string]string{"request_id": requestID, "session_id": session})
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		err := func() error {
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(pipURL, "/")+SessionRevokedPath, bytes.NewReader(body))
			if err != nil {
				return err
			}
			req.Header.Set("Content-Type", "application/json")
			res, err := hc.Do(req) //nolint:gosec // the tenant's own PIP (installer setting)
			if err != nil {
				return err
			}
			_ = res.Body.Close()
			if res.StatusCode/100 != 2 {
				return fmt.Errorf("status %d", res.StatusCode)
			}
			return nil
		}()
		if err != nil && log != nil {
			log.Warn("session end not told to the PIP (SSF receivers)", "request", requestID, "err", err)
		}
	}
}

// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-12-25
// Purpose: Tracks the link to the central management server and denies N2SF C and S resources while it is down.

package server

import (
	"log/slog"
	"sync"
	"time"
)

// DenyGradeDisconnected: this PDP is cut off from the centre (or never has a link to it) and
// the resource is of N2SF grade C or S. Such a resource is decided only by a PDP in contact
// with the centre; grade O is decided on the bundle this PDP holds.
const DenyGradeDisconnected = "DENY_GRADE_DISCONNECTED"

// DefaultDisconnectAfter is how long a PDP that polls the centre for bundles may go without a
// successful poll before it counts as cut off (ztop-pdp -central-disconnect-after). The poll runs
// every 10 s, so this is several missed polls, not one.
const DefaultDisconnectAfter = 60 * time.Second

// CentralLinkHeader is on every decision answer of a PDP that is cut off from the centre
// (value "down"), whatever the decision: a PEP that sees it drops the N2SF C and S permits it
// still has in its cache instead of using them until their ttl.
const CentralLinkHeader = "Ztop-Central-Link"

// CentralLink is this PDP's link to the central management server. While it is down the PDP
// decides only grade O on its local bundle and denies C and S (DenyGradeDisconnected); the
// bundle's own validity period and grace time still end the O decisions (BundleGuard).
//
// The link is up after a successful contact (Report(true): the bundle poll answered 200 or 304
// with a bundle that passed every check) and down once After has passed without one. Before
// the first contact it is down. Never marks a PDP that has no central link at all: a local PDP
// of a separated zone that only gets signed bundle files.
type CentralLink struct {
	After time.Duration // no successful contact for this long = disconnected
	Never bool          // no central link: always disconnected
	Now   func() time.Time
	Log   *slog.Logger

	mu     sync.Mutex
	lastOK time.Time
	down   bool // the state last logged
	seen   bool
}

func (l *CentralLink) now() time.Time {
	if l.Now != nil {
		return l.Now()
	}
	return time.Now()
}

// Report records the result of one contact with the centre.
func (l *CentralLink) Report(ok bool) {
	if l == nil || l.Never {
		return
	}
	l.mu.Lock()
	if ok {
		l.lastOK = l.now()
	}
	l.mu.Unlock()
	l.Disconnected() // logs a change of state
}

// Disconnected reports whether the PDP is cut off from the centre now. A nil link is never
// disconnected (the rule is off).
func (l *CentralLink) Disconnected() bool {
	if l == nil {
		return false
	}
	if l.Never {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	down := l.lastOK.IsZero() || l.now().Sub(l.lastOK) > l.After
	if l.Log != nil && (!l.seen || down != l.down) {
		if down {
			l.Log.Warn("central link down: N2SF C and S resources are denied, grade O is decided on the local bundle",
				"last_contact", l.lastOK, "after", l.After.String())
		} else {
			l.Log.Info("central link up: every grade is decided again")
		}
	}
	l.seen, l.down = true, down
	return down
}

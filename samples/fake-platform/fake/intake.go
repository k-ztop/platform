// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: Jail Koo (구자일) <jikoo@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Event and SIEM record types and intake logic of the fake platform.

package fake

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Event is the CloudEvents subset the intake keeps.
type Event struct {
	SpecVersion string         `json:"specversion"`
	ID          string         `json:"id"`
	Source      string         `json:"source"`
	Type        string         `json:"type"`
	Time        string         `json:"time,omitempty"`
	Data        map[string]any `json:"data"`
}

// SIEMType is the CloudEvents type of the example SIEM incidents the feed samples send.
const SIEMType = "kr.ztop.sample.siem.v1"

// Incidents the demo understands.
var Incidents = []string{"login_failure", "av_off", "risky_ip"}

// Record is one SIEM record before it becomes an event (REST·bulk·syslog·Kafka bodies).
type Record struct {
	ID       string `json:"id,omitempty"`
	Time     string `json:"time,omitempty"`
	Incident string `json:"incident"`
	User     string `json:"user,omitempty"`
	Device   string `json:"device,omitempty"`
	IP       string `json:"ip,omitempty"`
}

// ErrDropped explains why a record was not taken.
type ErrDropped struct{ Reason string }

func (e *ErrDropped) Error() string { return e.Reason }

// FromRecord turns a SIEM record into the event the PIP keeps (the mapping step).
func FromRecord(source string, r Record) (Event, error) {
	known := false
	for _, i := range Incidents {
		known = known || i == r.Incident
	}
	switch {
	case !known:
		return Event{}, &ErrDropped{"unknown_incident"}
	case r.User == "" && r.Device == "":
		return Event{}, &ErrDropped{"no_target"}
	}
	if r.ID == "" {
		r.ID = uuidv7()
	}
	if r.Time == "" {
		r.Time = time.Now().UTC().Format(time.RFC3339)
	}
	target := map[string]any{"type": "user", "id": r.User}
	if r.User == "" {
		target = map[string]any{"type": "device", "id": r.Device}
	}
	return Event{SpecVersion: "1.0", ID: r.ID, Source: source, Type: SIEMType, Time: r.Time,
		Data: map[string]any{"incident": r.Incident, "target": target, "user": r.User, "device": r.Device, "ip": r.IP}}, nil
}

// ParseBody reads one JSON value: a CloudEvent (has specversion) or a SIEM record.
func ParseBody(source string, raw json.RawMessage) (Event, error) {
	var probe map[string]any
	if err := json.Unmarshal(raw, &probe); err != nil {
		return Event{}, &ErrDropped{"bad_json"}
	}
	if _, ok := probe["specversion"]; ok {
		var e Event
		if err := json.Unmarshal(raw, &e); err != nil || e.ID == "" || e.Source == "" || e.Type == "" {
			return Event{}, &ErrDropped{"bad_cloudevent"}
		}
		return e, nil
	}
	var r Record
	if err := json.Unmarshal(raw, &r); err != nil {
		return Event{}, &ErrDropped{"bad_record"}
	}
	return FromRecord(source, r)
}

// Accept takes an event: duplicates (same source and id) are dropped, SIEM incidents change state.
func (p *Platform) Accept(e Event) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.seen[e.Source+"\x00"+e.ID] {
		return &ErrDropped{"duplicate"}
	}
	p.seen[e.Source+"\x00"+e.ID] = true
	p.events = append(p.events, e)
	if e.Type != SIEMType {
		return nil
	}
	inc, _ := e.Data["incident"].(string)
	t, _ := e.Data["target"].(map[string]any)
	id, _ := t["id"].(string)
	if usr, _ := e.Data["user"].(string); usr != "" {
		id = usr
	}
	if id == "" {
		return &ErrDropped{"no_target"}
	}
	u := p.user(id)
	switch inc {
	case "login_failure": // 5 within 60 s → step-up (PB-2)
		now := p.now()
		keep := u.failures[:0]
		for _, f := range u.failures {
			if now.Sub(f) < time.Minute {
				keep = append(keep, f)
			}
		}
		u.failures = append(keep, now)
		if len(u.failures) >= 5 {
			u.stepUp = true
		}
	case "av_off": // device non-compliant (RR-4)
		u.badDevice = true
	case "risky_ip": // block the subject (PB-1)
		u.blocked = true
	default:
		return &ErrDropped{"unknown_incident"}
	}
	// like the response engine after a signal: the PEPs drop the user's cached decisions (KF-PIP-13)
	p.F5.Send("reevaluate", Target{Type: "user", ID: id}, nil, "siem: "+inc)
	return nil
}

// Events returns what the intake accepted.
func (p *Platform) Events() []Event {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]Event(nil), p.events...)
}

// ParseCEF reads "CEF:0|Vendor|Product|Version|SignatureID|Name|Severity|ext". The signature ID is
// the incident; suser, dvchost and src carry the user, device and address.
func ParseCEF(source, msg string) (Event, error) {
	i := strings.Index(msg, "CEF:")
	if i < 0 {
		return Event{}, &ErrDropped{"not_cef"}
	}
	parts := strings.SplitN(msg[i:], "|", 8)
	if len(parts) != 8 {
		return Event{}, &ErrDropped{"bad_cef"}
	}
	r := Record{Incident: parts[4]}
	for _, kv := range strings.Fields(parts[7]) {
		k, v, _ := strings.Cut(kv, "=")
		switch k {
		case "suser":
			r.User = v
		case "dvchost":
			r.Device = v
		case "src":
			r.IP = v
		case "externalId":
			r.ID = v
		case "rt":
			r.Time = v
		}
	}
	return FromRecord(source, r)
}

// ParseSyslog reads one RFC 5424 message ("<PRI>1 TIME HOST APP PROCID MSGID SD MSG") whose MSG is
// CEF or a JSON SIEM record (a UTF-8 BOM before it is allowed).
func ParseSyslog(source, line string) (Event, error) {
	if !strings.HasPrefix(line, "<") {
		return Event{}, &ErrDropped{"not_rfc5424"}
	}
	f := strings.SplitN(line, " ", 7)
	if len(f) < 7 || !strings.HasSuffix(f[0], ">1") {
		return Event{}, &ErrDropped{"not_rfc5424"}
	}
	rest := f[6] // SD + MSG
	if strings.HasPrefix(rest, "-") {
		rest = strings.TrimPrefix(rest, "-")
	} else if strings.HasPrefix(rest, "[") {
		end := strings.Index(rest, "] ")
		if end < 0 {
			return Event{}, &ErrDropped{"bad_sd"}
		}
		rest = rest[end+1:]
	}
	msg := strings.TrimPrefix(strings.TrimSpace(rest), "\ufeff")
	if strings.HasPrefix(msg, "{") {
		return ParseBody(source, json.RawMessage(msg))
	}
	if strings.Contains(msg, "CEF:") {
		return ParseCEF(source, msg)
	}
	return Event{}, &ErrDropped{"unknown_format"}
}

// Reason is the drop reason of err, or "error".
func Reason(err error) string {
	var d *ErrDropped
	if errors.As(err, &d) {
		return d.Reason
	}
	return fmt.Sprint(err)
}

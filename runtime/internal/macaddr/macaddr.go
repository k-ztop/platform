// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-22
// Purpose: One spelling of device MAC addresses for the RADIUS gateway, the PDP and the PCH.

// Package macaddr writes a device MAC address one way: lower case hex pairs with colons,
// aa:bb:cc:dd:ee:ff, as device.posture mac_addresses carries it. The RADIUS gateway turns a
// Calling-Station-Id into it, the PDP looks the device up with it, the PCH links devices by it.
package macaddr

import "strings"

// Normalize returns s as aa:bb:cc:dd:ee:ff from the usual forms: colons, hyphens (RADIUS
// Calling-Station-Id, RFC 3580), Cisco dots or plain hex, any case. Anything else is "".
func Normalize(s string) string {
	var hex []byte
	for _, c := range []byte(strings.ToLower(strings.TrimSpace(s))) {
		switch {
		case c >= '0' && c <= '9' || c >= 'a' && c <= 'f':
			hex = append(hex, c)
		case c == ':' || c == '-' || c == '.':
		default:
			return ""
		}
	}
	if len(hex) != 12 {
		return ""
	}
	out := make([]byte, 0, 17)
	for i := 0; i < 12; i += 2 {
		if i > 0 {
			out = append(out, ':')
		}
		out = append(out, hex[i], hex[i+1])
	}
	return string(out)
}

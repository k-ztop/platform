// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-11-25
// Purpose: Tests of the public names component decisions are recorded under.

package server

import "testing"

func TestRecordName(t *testing.T) {
	for id, want := range map[string]string{
		"ztop-api-gateway-acme": "api",
		"ztop-radius-acme":      "radius",
		"ztop-pam-adapter-acme": "pam",
		"ztop-manager":          "manager",
		"ztop-acme":             "acme",    // only the prefix goes
		"app-pep":               "app-pep", // not a ztop- name: as it is
	} {
		if got := recordName(id, "acme"); got != want {
			t.Errorf("%s: %q, want %q", id, got, want)
		}
	}
	if got := recordName("ztop-api-gateway-default", ""); got != "api-gateway-default" {
		t.Errorf("no tenant: %q", got)
	}
}

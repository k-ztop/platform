// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Conformance tests running the shared contract and NIST table cases against the policy tool.

package policytool_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
	"testing"

	"github.com/k-ztop/platform/runtime/toolchain/policy"
	"github.com/k-ztop/platform/runtime/toolchain/policytool"
	"github.com/k-ztop/platform/testkit/cases"
	"github.com/k-ztop/platform/testkit/kit"
)

// TestConformance runs the testkit Java-Go contract cases (T-CON) and the policy model rows of
// the NIST SP 1800-35 table (T-NST-07~09) against this tool in process.
func TestConformance(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	s, err := policy.NewSigner(k)
	if err != nil {
		t.Fatal(err)
	}
	env := &kit.Env{Spec: kit.FindSpec("")}
	env.Hooks.PolicyTool = func(args []string, stdin []byte) ([]byte, error) {
		var out bytes.Buffer
		err := policytool.Run(context.Background(), args, bytes.NewReader(stdin), &out, policytool.Options{Signer: s})
		return out.Bytes(), err
	}
	n := 0
	for _, r := range kit.Run(env, cases.All(), kit.Filter{IDs: []string{"T-CON", "T-NST-07", "T-NST-08", "T-NST-09"}}) {
		n++
		if r.Status != kit.Pass {
			t.Errorf("%s %s %s: %s", r.ID, r.Status, r.Title, strings.Join(r.Messages, "; "))
		}
	}
	if n != 8 {
		t.Errorf("%d cases ran, want 8 (T-CON-01~05, T-NST-07~09)", n)
	}
}

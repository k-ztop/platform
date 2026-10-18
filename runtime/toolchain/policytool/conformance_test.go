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

// TestConformance runs the testkit Java-Go contract cases (T-CON) against this tool in process.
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
	for _, r := range kit.Run(env, cases.All(), kit.Filter{IDs: []string{"T-CON"}}) {
		if r.Status != kit.Pass {
			t.Errorf("%s %s %s: %s", r.ID, r.Status, r.Title, strings.Join(r.Messages, "; "))
		}
	}
}

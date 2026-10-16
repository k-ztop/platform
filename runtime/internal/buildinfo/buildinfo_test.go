package buildinfo

import (
	"strings"
	"testing"
)

func TestString(t *testing.T) {
	got := String("ztop-test")
	if !strings.HasPrefix(got, "ztop-test 0.0.0-dev+0 (unknown, go") {
		t.Fatalf("unexpected: %q", got)
	}
}

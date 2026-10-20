// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-20
// Purpose: Tests of the RFC 8785 canonicalization and digest against the shared vectors.

package contextcontract

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"os"
	"testing"
)

type jcsVectors struct {
	Canonical []struct {
		Name, Input, Canonical string
	} `json:"canonical"`
	Numbers []struct {
		Bits, Text string
	} `json:"numbers"`
	DigestSame      [][2]string `json:"digest_same"`
	DigestDifferent [][2]string `json:"digest_different"`
	Invalid         []struct {
		Name, Input string
	} `json:"invalid"`
}

func loadJCS(t *testing.T) jcsVectors {
	t.Helper()
	b, err := os.ReadFile("testdata/jcs-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v jcsVectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestCanonicalize(t *testing.T) {
	v := loadJCS(t)
	for _, c := range v.Canonical {
		got, err := Canonicalize([]byte(c.Input))
		if err != nil {
			t.Errorf("%s: %v", c.Name, err)
			continue
		}
		if string(got) != c.Canonical {
			t.Errorf("%s:\n got %s\nwant %s", c.Name, got, c.Canonical)
		}
	}
	for _, c := range v.Invalid {
		if _, err := Canonicalize([]byte(c.Input)); err == nil {
			t.Errorf("%s: accepted", c.Name)
		}
	}
	if _, err := Canonicalize([]byte(`{"a":1,"a":1}`)); !errors.Is(err, ErrDuplicateKey) {
		t.Errorf("duplicate member: %v", err)
	}
}

func TestFormatNumber(t *testing.T) {
	for _, c := range loadJCS(t).Numbers {
		b, err := hex.DecodeString(c.Bits)
		if err != nil {
			t.Fatal(err)
		}
		f := math.Float64frombits(binary.BigEndian.Uint64(b))
		if got := FormatNumber(f); got != c.Text {
			t.Errorf("%s: got %s, want %s", c.Bits, got, c.Text)
		}
	}
}

func TestDigest(t *testing.T) {
	v := loadJCS(t)
	for _, p := range v.DigestSame {
		a, err1 := Digest([]byte(p[0]))
		b, err2 := Digest([]byte(p[1]))
		if err1 != nil || err2 != nil || a != b {
			t.Errorf("same body, different digest: %s %s (%v %v)", a, b, err1, err2)
		}
	}
	for _, p := range v.DigestDifferent {
		a, _ := Digest([]byte(p[0]))
		b, _ := Digest([]byte(p[1]))
		if a == b {
			t.Errorf("different bodies, same digest: %s / %s", p[0], p[1])
		}
	}
	d, _ := Digest([]byte(`{}`))
	if d != "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a" {
		t.Errorf("digest of {} = %s", d)
	}
}

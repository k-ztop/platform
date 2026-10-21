// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-21
// Purpose: Serial list of revoked sender certificates, read again when the file changes.

package mtls

import (
	"bufio"
	"bytes"
	"crypto/x509"
	"errors"
	"io/fs"
	"math/big"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Revoked is a file of revoked certificate serial numbers (hex, one per line, '#' starts a
// comment), written by ztopctl source-cert revoke. The file is looked at again at most every
// Every (default 5 s) and read when its size or time changed. A missing file revokes nothing; a
// file that cannot be read or has a line that is not a serial revokes every certificate until
// it is fixed (a broken list must not let a revoked sender in).
type Revoked struct {
	File  string
	Every time.Duration

	mu      sync.Mutex
	checked time.Time
	stamp   string
	serials map[string]bool
	broken  bool
}

// Has reports a revoked certificate.
func (v *Revoked) Has(c *x509.Certificate) bool {
	if v == nil || v.File == "" || c == nil || c.SerialNumber == nil {
		return false
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	every := v.Every
	if every <= 0 {
		every = 5 * time.Second
	}
	if now := time.Now(); v.serials == nil || now.Sub(v.checked) >= every {
		v.checked = now
		v.reload()
	}
	return v.broken || v.serials[c.SerialNumber.Text(16)]
}

func (v *Revoked) reload() {
	st, err := os.Stat(v.File)
	if errors.Is(err, fs.ErrNotExist) {
		v.stamp, v.serials, v.broken = "", map[string]bool{}, false
		return
	}
	if err != nil {
		v.broken = true
		return
	}
	stamp := st.ModTime().String() + "/" + strconv.FormatInt(st.Size(), 10)
	if stamp == v.stamp && v.serials != nil {
		return
	}
	b, err := os.ReadFile(v.File) //nolint:gosec // operator's configuration
	if err != nil {
		v.broken = true
		return
	}
	m, err := ParseRevoked(b)
	if err != nil {
		v.broken = true
		return
	}
	v.stamp, v.serials, v.broken = stamp, m, false
}

// ParseRevoked reads the serial list (lower-case hex without leading zeros, as
// big.Int.Text(16) writes it; other spellings are normalised).
func ParseRevoked(b []byte) (map[string]bool, error) {
	m := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "#")
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		n, ok := new(big.Int).SetString(strings.ReplaceAll(line, ":", ""), 16)
		if !ok || n.Sign() < 0 {
			return nil, errors.New("revoked list: " + line + " is not a hex serial")
		}
		m[n.Text(16)] = true
	}
	return m, sc.Err()
}

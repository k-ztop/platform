// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: Jail Koo (구자일) <jikoo@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Read-only reader of Keycloak organization members through the admin API.

// Package kcdir reads the members of a tenant's Keycloak organization (D19) through the admin
// API with a read-only service account (view-users, query-groups; client_credentials): the
// source of ztop-scim (DS-2) and ztop-ldap (RT-26). It never writes to Keycloak.
package kcdir

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// User is one organization member.
type User struct {
	ID         string              `json:"id"`
	Username   string              `json:"username"`
	FirstName  string              `json:"firstName"`
	LastName   string              `json:"lastName"`
	Email      string              `json:"email"`
	Enabled    bool                `json:"enabled"`
	Attributes map[string][]string `json:"attributes"`
	Groups     []string            `json:"-"`
}

// Attr returns the first value of the first attribute name present.
func (u User) Attr(names ...string) string {
	for _, n := range names {
		if v := u.Attributes[n]; len(v) > 0 {
			return v[0]
		}
	}
	return ""
}

// Reader reads one organization.
type Reader struct {
	Base   string // e.g. https://auth.<server>
	Realm  string // ztop
	OrgID  string
	HTTP   *http.Client
	Token  func(ctx context.Context) (string, error)
	Groups bool // also read each member's groups
}

// get calls the admin API; it returns the HTTP status with the error.
func (r *Reader) get(ctx context.Context, path string, out any) (int, error) {
	//nolint:gosec // the IdP URL is the operator's configuration
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(r.Base, "/")+"/admin/realms/"+url.PathEscape(r.Realm)+path, nil)
	if err != nil {
		return 0, err
	}
	if r.Token != nil {
		t, err := r.Token(ctx)
		if err != nil {
			return 0, err
		}
		req.Header.Set("Authorization", "Bearer "+t)
	}
	res, err := r.HTTP.Do(req) //nolint:gosec // see above
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return res.StatusCode, fmt.Errorf("keycloak %s: status %d", path, res.StatusCode)
	}
	return res.StatusCode, json.NewDecoder(io.LimitReader(res.Body, 64<<20)).Decode(out)
}

func (r *Reader) groups(ctx context.Context, u *User) error {
	if !r.Groups {
		return nil
	}
	var gs []struct {
		Name string `json:"name"`
	}
	if _, err := r.get(ctx, "/users/"+url.PathEscape(u.ID)+"/groups", &gs); err != nil {
		return err
	}
	for _, g := range gs {
		u.Groups = append(u.Groups, g.Name)
	}
	return nil
}

// List returns every member (100 per page).
func (r *Reader) List(ctx context.Context) ([]User, error) {
	var out []User
	for first := 0; ; first += 100 {
		var page []User
		if _, err := r.get(ctx, "/organizations/"+url.PathEscape(r.OrgID)+"/members?first="+strconv.Itoa(first)+"&max=100", &page); err != nil {
			return nil, err
		}
		for i := range page {
			if err := r.groups(ctx, &page[i]); err != nil {
				return nil, err
			}
		}
		out = append(out, page...)
		if len(page) < 100 {
			return out, nil
		}
	}
}

// Get reads one member; found=false when the user left the organization or is gone.
func (r *Reader) Get(ctx context.Context, id string) (User, bool, error) {
	var u User
	st, err := r.get(ctx, "/organizations/"+url.PathEscape(r.OrgID)+"/members/"+url.PathEscape(id), &u)
	if st == http.StatusNotFound {
		return User{}, false, nil
	}
	if err != nil {
		return User{}, false, err
	}
	if err := r.groups(ctx, &u); err != nil {
		return User{}, false, err
	}
	return u, true, nil
}

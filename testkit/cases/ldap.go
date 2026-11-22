// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: Jail Koo (구자일) <jikoo@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Conformance cases for the read-only ztop-ldap directory view.

package cases

import (
	"errors"
	"strings"

	"github.com/go-ldap/ldap/v3"

	"github.com/k-ztop/platform/testkit/fixtures"
	"github.com/k-ztop/platform/testkit/kit"
)

// ztop-ldap (D13, D22, D53): read-only LDAP v3 view of a tenant. The fixture directory
// (fixtures.LDAPDirectory) is loaded in the target; bind passwords are checked by the verifier
// (Keycloak extension in production, KR-14), so the cases get a working password from the
// LDAPPassword hook and skip without it.

func ldapConn(t *kit.T) *ldap.Conn {
	u := t.Env().URL(kit.TargetLDAP)
	c, err := ldap.DialURL(u)
	if err != nil {
		t.NotImplf("LDAP %s does not answer: %v", u, err)
	}
	return c
}

func ldapBind(t *kit.T, c *ldap.Conn, user string) {
	pw := t.Env().Hooks.LDAPPassword
	if pw == nil {
		t.Skipf("no LDAPPassword hook: the target's bind verifier is not under testkit control")
	}
	if err := c.Bind(fixtures.LDAPUserDN(user), pw(user)); err != nil {
		t.Fatalf("bind %s: %v", user, err)
	}
}

func ldapCode(err error) uint16 {
	var le *ldap.Error
	if errors.As(err, &le) {
		return le.ResultCode
	}
	return 0
}

func search(t *kit.T, c *ldap.Conn, base, filter string, attrs ...string) ([]*ldap.Entry, error) {
	r, err := c.Search(ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 5, false, filter, attrs, nil))
	if err != nil {
		return nil, err
	}
	return r.Entries, nil
}

func ldapCases() []kit.Case {
	ld := kit.TargetLDAP
	refs := func(more ...string) []string { return append([]string{"D13", "D53", "ZT-COM-11"}, more...) }
	return []kit.Case{
		{ID: "T-LDP-01", Title: "RootDSE: LDAP v3, 테넌트 이름 공간(namingContexts)", Target: ld, Refs: refs("RFC 4512"), Run: func(t *kit.T) {
			c := ldapConn(t)
			defer c.Close()
			r, err := c.Search(ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 5, false,
				"(objectClass=*)", []string{"namingContexts", "supportedLDAPVersion"}, nil))
			if err != nil || len(r.Entries) != 1 {
				t.Fatalf("RootDSE: %v", err)
			}
			e := r.Entries[0]
			t.Check(has(e.GetAttributeValues("supportedLDAPVersion"), "3"), "supportedLDAPVersion %v", e.GetAttributeValues("supportedLDAPVersion"))
			t.Check(has(e.GetAttributeValues("namingContexts"), fixtures.LDAPBaseDN), "namingContexts %v", e.GetAttributeValues("namingContexts"))
		}},
		{ID: "T-LDP-02", Title: "bind: 맞는 비밀번호 성공, 틀린 비밀번호 49, 빈 비밀번호(비인증 bind) 거부", Target: ld, Refs: refs("D22", "UT-04", "RFC 4513 5.1.2"), Run: func(t *kit.T) {
			c := ldapConn(t)
			defer c.Close()
			ldapBind(t, c, "alice")
			err := c.Bind(fixtures.LDAPUserDN("alice"), "wrong-"+kit.NewRequestID())
			t.Check(ldapCode(err) == ldap.LDAPResultInvalidCredentials, "wrong password: %v", err)
			err = c.Bind(fixtures.LDAPUserDN("alice"), "")
			t.Check(err != nil, "empty password bind accepted")
		}},
		{ID: "T-LDP-03", Title: "익명 검색 거부(디렉터리 내용 노출 없음)", Target: ld, Refs: refs("UT-07"), Run: func(t *kit.T) {
			c := ldapConn(t)
			defer c.Close()
			es, err := search(t, c, fixtures.LDAPBaseDN, "(uid=*)", "uid")
			t.Check(err != nil || len(es) == 0, "anonymous search returned %d entries", len(es))
		}},
		{ID: "T-LDP-04", Title: "bind 뒤 사용자 검색: uid·cn·mail·memberOf", Target: ld, Refs: refs("UT-04", "IT-03"), Run: func(t *kit.T) {
			c := ldapConn(t)
			defer c.Close()
			ldapBind(t, c, "alice")
			es, err := search(t, c, fixtures.LDAPBaseDN, "(uid=alice)", "uid", "cn", "mail", "memberOf")
			if err != nil || len(es) != 1 {
				t.Fatalf("search uid=alice: %d entries, %v", len(es), err)
			}
			e := es[0]
			t.Check(strings.EqualFold(e.DN, fixtures.LDAPUserDN("alice")), "DN %s", e.DN)
			t.Check(e.GetAttributeValue("mail") != "", "no mail")
			t.Check(has(e.GetAttributeValues("memberOf"), fixtures.LDAPGroupDN("dev")), "memberOf %v", e.GetAttributeValues("memberOf"))
		}},
		{ID: "T-LDP-05", Title: "복합 필터·그룹 검색 (and·or·not·부분 문자열·member)", Target: ld, Refs: refs("RFC 4515"), Run: func(t *kit.T) {
			c := ldapConn(t)
			defer c.Close()
			ldapBind(t, c, "alice")
			es, err := search(t, c, fixtures.LDAPBaseDN, "(&(objectClass=inetOrgPerson)(memberOf="+fixtures.LDAPGroupDN("dev")+")(!(uid=mallory)))", "uid")
			if err != nil {
				t.Fatalf("%v", err)
			}
			var uids []string
			for _, e := range es {
				uids = append(uids, e.GetAttributeValue("uid"))
			}
			t.Check(has(uids, "alice") && !has(uids, "mallory") && !has(uids, "bob"), "dev members without mallory: %v", uids)
			es, err = search(t, c, fixtures.LDAPBaseDN, "(|(uid=bo*)(cn=*arol*))", "uid")
			t.Check(err == nil && len(es) == 2, "substring/or filter: %d entries, %v", len(es), err)
			es, err = search(t, c, fixtures.LDAPBaseDN, "(&(objectClass=groupOfNames)(cn=dev))", "member")
			if t.Check(err == nil && len(es) == 1, "group dev: %v", err) {
				t.Check(has(es[0].GetAttributeValues("member"), fixtures.LDAPUserDN("alice")), "member %v", es[0].GetAttributeValues("member"))
			}
		}},
		{ID: "T-LDP-06", Title: "쓰기(add·modify·delete) → unwillingToPerform(53) 읽기 전용", Target: ld, Refs: refs("LdapDirectory.read_only"), Run: func(t *kit.T) {
			c := ldapConn(t)
			defer c.Close()
			ldapBind(t, c, "alice")
			mod := ldap.NewModifyRequest(fixtures.LDAPUserDN("alice"), nil)
			mod.Replace("mail", []string{"x@example.test"})
			t.Check(ldapCode(c.Modify(mod)) == ldap.LDAPResultUnwillingToPerform, "modify was not refused with 53")
			add := ldap.NewAddRequest("uid=eve,ou=people,"+fixtures.LDAPBaseDN, nil)
			add.Attribute("objectClass", []string{"inetOrgPerson"})
			t.Check(ldapCode(c.Add(add)) == ldap.LDAPResultUnwillingToPerform, "add was not refused with 53")
			t.Check(ldapCode(c.Del(ldap.NewDelRequest(fixtures.LDAPUserDN("bob"), nil))) == ldap.LDAPResultUnwillingToPerform, "delete was not refused with 53")
		}},
		{ID: "T-LDP-07", Title: "다른 테넌트 이름 공간은 보이지 않음 (DN으로 테넌트 분리)", Target: ld, Refs: refs("D1", "UT-07"), Run: func(t *kit.T) {
			c := ldapConn(t)
			defer c.Close()
			ldapBind(t, c, "alice")
			es, err := search(t, c, "o=other", "(uid=*)", "uid")
			t.Check(len(es) == 0, "other tenant returned %d entries", len(es))
			t.Check(err == nil || ldapCode(err) == ldap.LDAPResultNoSuchObject, "other tenant: %v", err)
		}},
	}
}

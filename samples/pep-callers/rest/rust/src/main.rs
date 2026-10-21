// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-21
// Purpose: PEP caller sample in Rust (ureq and serde_json, pinned) that sends AuthZEN evaluation requests to the PEP Agent.

//! P1 REST 직접 호출 (Rust, 의존성 ureq·serde_json 두 개, 판 고정) - AuthZEN 1.0 POST /access/v1/evaluation 을 PEP Agent에 보낸다.
//! 세 기능을 한 흐름으로: ① 인증(ID 토큰을 넘김, 부족하면 추가 인증) ② 권한 확인(공개·민감·기밀) ③ 차단(위험 신호 뒤 같은 요청이 막힘).
//!
//!   ZTOP_PEP_URL=http://127.0.0.1:8280 ZTOP_ID_TOKEN=… ZTOP_ID_TOKEN_STEPUP=… ZTOP_DEVICE_ID=… cargo run --release
//!
//! 실제 설치에서는 PDP가 토큰을 검증한다. 시험용 가짜 플랫폼은 ZTOP_FAKE=1 이면 /fake/token 에서 토큰을 받는다.
//! 같은 서버의 PEP Agent(루프백)에 평문 HTTP로 묻으므로 TLS 기능은 끈다(ureq default-features = false).

use std::{env, process::ExitCode, thread, time::Duration};

use serde_json::{json, Value};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn var(k: &str, def: &str) -> String {
    env::var(k).ok().filter(|v| !v.is_empty()).unwrap_or_else(|| def.to_string())
}

struct Pep {
    url: String,
    prefix: String,
    device: String,
    agent: ureq::Agent,
}

/// subject.id 를 채우려고 토큰 내용에서 sub 만 읽는다(검증은 PDP).
fn sub_of(token: &str) -> String {
    let Some(part) = token.split('.').nth(1) else { return String::new() };
    let Some(raw) = b64url(part) else { return String::new() };
    serde_json::from_slice::<Value>(&raw).ok().and_then(|c| c["sub"].as_str().map(str::to_string)).unwrap_or_default()
}

/// base64url (no padding) decoder, enough for a JWT payload.
fn b64url(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes().filter(|&c| c != b'=') {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

impl Pep {
    fn evaluate(&self, token: &str, grade: &str) -> Result<Value> {
        let mut props = json!({ "id_token": token });
        if !self.device.is_empty() {
            props["device_id"] = json!(self.device); // 실제 설치: 민감·기밀은 기기 상태를 본다(없으면 DENY_DEVICE)
        }
        let body = json!({
            "subject": { "type": "user", "id": sub_of(token), "properties": props },
            "resource": { "type": "web_page", "id": format!("{}{grade}", self.prefix), "properties": { "n2sf_grade": grade } },
            "action": { "name": "read" },
        });
        let mut res = self
            .agent
            .post(format!("{}/access/v1/evaluation", self.url))
            .header("Content-Type", "application/json")
            .send(body.to_string())?;
        if res.status().as_u16() != 200 {
            return Err(format!("HTTP {}", res.status().as_u16()).into());
        }
        Ok(serde_json::from_str(&res.body_mut().read_to_string()?)?)
    }

    fn fake_token(&self, sub: &str, acr: &str) -> Result<String> {
        let mut res = self.agent.get(format!("{}/fake/token?sub={sub}&acr={acr}", self.url)).call()?;
        let v: Value = serde_json::from_str(&res.body_mut().read_to_string()?)?;
        Ok(v["id_token"].as_str().unwrap_or_default().to_string())
    }
}

fn allowed(d: &Value) -> bool {
    d["decision"].as_bool() == Some(true)
}

/// 추가 인증 의무(step_up)의 params, 없으면 None
fn step_up(d: &Value) -> Option<&Value> {
    d["context"]["obligations"].as_array()?.iter().find(|o| o["type"] == "step_up").map(|o| &o["params"])
}

fn show(label: &str, d: &Value) {
    let obl: Vec<&str> = d["context"]["obligations"]
        .as_array()
        .map(|a| a.iter().filter_map(|o| o["type"].as_str()).filter(|t| *t != "step_up").collect())
        .unwrap_or_default();
    if allowed(d) {
        let extra = if obl.is_empty() { String::new() } else { format!(" (의무: {})", obl.join(", ")) };
        println!("   {label} → 허용{extra}");
    } else if let Some(p) = step_up(d) {
        println!("   {label} → 추가 인증 필요: {} ({}초 안 인증)", p["acr_values"].as_str().unwrap_or("?"), p["max_age"]);
    } else {
        let codes: Vec<&str> = d["context"]["reason_codes"].as_array().map(|a| a.iter().filter_map(Value::as_str).collect()).unwrap_or_default();
        println!("   {label} → 거부 {}", codes.join(","));
    }
}

fn run() -> Result<u8> {
    let config = ureq::Agent::config_builder().http_status_as_error(false).timeout_global(Some(Duration::from_secs(5))).build();
    let pep = Pep {
        url: var("ZTOP_PEP_URL", "http://127.0.0.1:8280").trim_end_matches('/').to_string(),
        prefix: var("ZTOP_RESOURCE_PREFIX", "/demo/pages/"),
        device: var("ZTOP_DEVICE_ID", ""),
        agent: config.into(),
    };
    let (mut tok, mut strong) = (var("ZTOP_ID_TOKEN", ""), var("ZTOP_ID_TOKEN_STEPUP", ""));
    if var("ZTOP_FAKE", "") == "1" {
        (tok, strong) = (pep.fake_token("u-1024", "loa2")?, pep.fake_token("u-1024", "loa3")?);
    }
    if tok.is_empty() {
        eprintln!("ZTOP_ID_TOKEN (통합 로그인 ID 토큰)이 필요합니다");
        return Ok(2);
    }
    println!("K-ZTOP 호출 샘플 - P1 REST 직접 호출 (Rust)");
    println!("① 인증: 사용자 {} 의 ID 토큰을 판단 요청에 넣습니다", sub_of(&tok));
    println!("② 권한 확인");
    let mut tok_s = tok.clone(); // ③에서 민감(S)을 다시 물을 토큰: 추가 인증으로 열렸으면 더 강한 토큰
    for (grade, label) in [("O", "공개(O)"), ("S", "민감(S)"), ("C", "기밀(C)")] {
        let d = pep.evaluate(&tok, grade)?;
        show(label, &d);
        if !allowed(&d) && step_up(&d).is_some() && !strong.is_empty() {
            println!("   → 더 강한 인증으로 다시 로그인한 토큰으로 다시 묻습니다");
            let again = pep.evaluate(&strong, grade)?;
            show(label, &again);
            if grade == "S" && allowed(&again) {
                tok_s = strong.clone();
            }
        }
    }
    let wait: u32 = var("ZTOP_WAIT", "60").parse()?;
    let first = pep.evaluate(&tok_s, "S")?;
    println!("③ 차단: 같은 요청(민감 S)을 1초마다 다시 묻습니다(최대 {wait}초). 위험 신호가 오면 막힙니다");
    if !allowed(&first) {
        println!("   민감(S)이 처음부터 허용되지 않아 차단을 볼 수 없습니다(기기 id ZTOP_DEVICE_ID·인증 수준 확인)");
        return Ok(4);
    }
    for _ in 0..wait {
        let d = pep.evaluate(&tok_s, "S")?;
        if !allowed(&d) {
            show("민감(S)", &d);
            return Ok(0);
        }
        thread::sleep(Duration::from_secs(1));
    }
    println!("   제한 시간 안에 차단되지 않았습니다");
    Ok(3)
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("판단 요청 실패: {e}");
            ExitCode::from(1)
        }
    }
}

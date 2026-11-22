// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: PEP caller sample in TypeScript that sends AuthZEN evaluation requests to the PEP Agent.

// P1 REST 직접 호출 (TypeScript, Node 22.18+ 내장 fetch·타입 지우기) - AuthZEN 1.0 POST /access/v1/evaluation 을 PEP Agent에 보낸다.
// 세 기능을 한 흐름으로: ① 인증(ID 토큰을 넘김, 부족하면 추가 인증) ② 권한 확인(공개·민감·기밀) ③ 차단(위험 신호 뒤 같은 요청이 막힘).
//
//   ZTOP_PEP_URL=http://127.0.0.1:8280 ZTOP_ID_TOKEN=… ZTOP_ID_TOKEN_STEPUP=… ZTOP_DEVICE_ID=… node flow.ts
//
// 실제 설치에서는 PDP가 토큰을 검증한다. 시험용 가짜 플랫폼은 ZTOP_FAKE=1 이면 /fake/token 에서 토큰을 받는다.

interface Obligation {
  type: string;
  params?: Record<string, unknown>;
}
interface Decision {
  decision: boolean;
  context: { decision_id: string; reason_codes?: string[]; obligations?: Obligation[] };
}

const PEP = (process.env.ZTOP_PEP_URL ?? 'http://127.0.0.1:8280').replace(/\/+$/, '');
const PREFIX = process.env.ZTOP_RESOURCE_PREFIX ?? '/demo/pages/';
const DEVICE = process.env.ZTOP_DEVICE_ID ?? ''; // 실제 설치: 민감·기밀은 기기 상태를 본다(없으면 DENY_DEVICE)

/** subject.id 를 채우려고 토큰 내용에서 sub 만 읽는다(검증은 PDP). */
function subOf(token: string): string {
  try {
    return JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString('utf8')).sub ?? '';
  } catch {
    return '';
  }
}

async function evaluate(token: string, grade: string): Promise<Decision> {
  const properties: Record<string, string> = { id_token: token };
  if (DEVICE) properties.device_id = DEVICE;
  const res = await fetch(`${PEP}/access/v1/evaluation`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      subject: { type: 'user', id: subOf(token), properties },
      resource: { type: 'web_page', id: PREFIX + grade, properties: { n2sf_grade: grade } },
      action: { name: 'read' },
    }),
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return (await res.json()) as Decision;
}

/** 추가 인증 의무(step_up), 없으면 undefined */
function stepUp(d: Decision): Obligation | undefined {
  return (d.context.obligations ?? []).find((o) => o.type === 'step_up');
}

function show(label: string, d: Decision): void {
  const obl = (d.context.obligations ?? []).filter((o) => o.type !== 'step_up').map((o) => o.type);
  const step = stepUp(d);
  if (d.decision) console.log(`   ${label} → 허용${obl.length ? ` (의무: ${obl.join(', ')})` : ''}`);
  else if (step) console.log(`   ${label} → 추가 인증 필요: ${step.params?.acr_values} (${step.params?.max_age}초 안 인증)`);
  else console.log(`   ${label} → 거부 ${(d.context.reason_codes ?? []).join(',')}`);
}

async function fakeToken(sub: string, acr: string): Promise<string> {
  return ((await (await fetch(`${PEP}/fake/token?sub=${sub}&acr=${acr}`)).json()) as { id_token: string }).id_token;
}

async function main(): Promise<number> {
  let tok = process.env.ZTOP_ID_TOKEN ?? '';
  let strong = process.env.ZTOP_ID_TOKEN_STEPUP ?? '';
  if (process.env.ZTOP_FAKE === '1') [tok, strong] = [await fakeToken('u-1024', 'loa2'), await fakeToken('u-1024', 'loa3')];
  if (!tok) {
    console.error('ZTOP_ID_TOKEN (통합 로그인 ID 토큰)이 필요합니다');
    return 2;
  }
  console.log('K-ZTOP 호출 샘플 - P1 REST 직접 호출 (TypeScript)');
  console.log(`① 인증: 사용자 ${subOf(tok)} 의 ID 토큰을 판단 요청에 넣습니다`);
  console.log('② 권한 확인');
  let tokS = tok; // ③에서 민감(S)을 다시 물을 토큰: 추가 인증으로 열렸으면 더 강한 토큰
  for (const [grade, label] of [['O', '공개(O)'], ['S', '민감(S)'], ['C', '기밀(C)']]) {
    const d = await evaluate(tok, grade);
    show(label, d);
    if (!d.decision && stepUp(d) && strong) {
      console.log('   → 더 강한 인증으로 다시 로그인한 토큰으로 다시 묻습니다');
      const again = await evaluate(strong, grade);
      show(label, again);
      if (grade === 'S' && again.decision) tokS = strong;
    }
  }
  const wait = Number(process.env.ZTOP_WAIT ?? '60');
  const first = await evaluate(tokS, 'S');
  console.log(`③ 차단: 같은 요청(민감 S)을 1초마다 다시 묻습니다(최대 ${wait}초). 위험 신호가 오면 막힙니다`);
  if (!first.decision) {
    console.log('   민감(S)이 처음부터 허용되지 않아 차단을 볼 수 없습니다(기기 id ZTOP_DEVICE_ID·인증 수준 확인)');
    return 4;
  }
  for (let i = 0; i < wait; i++) {
    const d = await evaluate(tokS, 'S');
    if (!d.decision) {
      show('민감(S)', d);
      return 0;
    }
    await new Promise((r) => setTimeout(r, 1000));
  }
  console.log('   제한 시간 안에 차단되지 않았습니다');
  return 3;
}

main().then((code) => process.exit(code), (e) => (console.error('판단 요청 실패:', e.message), process.exit(1)));

<?php
// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-21
// Purpose: PEP caller sample in PHP (8.1+, curl and json extensions only) that sends AuthZEN evaluation requests to the PEP Agent.

// P1 REST 직접 호출 (PHP 8.1 이상, 확장 curl·json만) - AuthZEN 1.0 POST /access/v1/evaluation 을 PEP Agent에 보낸다.
// 세 기능을 한 흐름으로: ① 인증(ID 토큰을 넘김, 부족하면 추가 인증) ② 권한 확인(공개·민감·기밀) ③ 차단(위험 신호 뒤 같은 요청이 막힘).
//
//   ZTOP_PEP_URL=http://127.0.0.1:8280 ZTOP_ID_TOKEN=… ZTOP_ID_TOKEN_STEPUP=… ZTOP_DEVICE_ID=… php flow.php
//
// 실제 설치에서는 PDP가 토큰을 검증한다. 시험용 가짜 플랫폼은 ZTOP_FAKE=1 이면 /fake/token 에서 토큰을 받는다.
// 웹 앱(라라벨 등)에서는 같은 evaluate()를 미들웨어에서 부르고, 거부면 403·추가 인증이면 다시 로그인으로 보낸다.

declare(strict_types=1);

function env(string $k, string $def = ''): string
{
    $v = getenv($k);
    return $v === false || $v === '' ? $def : $v;
}

$PEP = rtrim(env('ZTOP_PEP_URL', 'http://127.0.0.1:8280'), '/');
$PREFIX = env('ZTOP_RESOURCE_PREFIX', '/demo/pages/');
$DEVICE = env('ZTOP_DEVICE_ID'); // 실제 설치: 민감·기밀은 기기 상태를 본다(없으면 DENY_DEVICE)

/** subject.id 를 채우려고 토큰 내용에서 sub 만 읽는다(검증은 PDP). */
function sub_of(string $token): string
{
    $p = explode('.', $token);
    if (count($p) < 2) {
        return '';
    }
    $c = json_decode((string) base64_decode(strtr($p[1], '-_', '+/')), true);
    return is_array($c) ? (string) ($c['sub'] ?? '') : '';
}

/** @return array<string, mixed> */
function http_json(string $method, string $url, ?array $body = null): array
{
    $h = curl_init($url);
    curl_setopt_array($h, [
        CURLOPT_CUSTOMREQUEST => $method,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT => 5,
        CURLOPT_HTTPHEADER => ['Content-Type: application/json'],
    ]);
    if ($body !== null) {
        curl_setopt($h, CURLOPT_POSTFIELDS, json_encode($body, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR));
    }
    $raw = curl_exec($h);
    $status = curl_getinfo($h, CURLINFO_RESPONSE_CODE);
    $err = curl_error($h);
    curl_close($h);
    if ($raw === false) {
        throw new RuntimeException($err);
    }
    if ($status !== 200) {
        throw new RuntimeException("HTTP $status");
    }
    return json_decode((string) $raw, true, 64, JSON_THROW_ON_ERROR);
}

/** @return array<string, mixed> */
function evaluate(string $token, string $grade): array
{
    global $PEP, $PREFIX, $DEVICE;
    $props = ['id_token' => $token];
    if ($DEVICE !== '') {
        $props['device_id'] = $DEVICE;
    }
    return http_json('POST', "$PEP/access/v1/evaluation", [
        'subject' => ['type' => 'user', 'id' => sub_of($token), 'properties' => $props],
        'resource' => ['type' => 'web_page', 'id' => $PREFIX . $grade, 'properties' => ['n2sf_grade' => $grade]],
        'action' => ['name' => 'read'],
    ]);
}

/** 추가 인증 의무(step_up)의 params, 없으면 null */
function step_up(array $d): ?array
{
    foreach ($d['context']['obligations'] ?? [] as $o) {
        if (($o['type'] ?? '') === 'step_up') {
            return $o['params'] ?? [];
        }
    }
    return null;
}

function show(string $label, array $d): void
{
    $obl = [];
    foreach ($d['context']['obligations'] ?? [] as $o) {
        if ($o['type'] !== 'step_up') {
            $obl[] = $o['type'];
        }
    }
    $step = step_up($d);
    if (!empty($d['decision'])) {
        echo "   $label → 허용" . ($obl ? ' (의무: ' . implode(', ', $obl) . ')' : '') . "\n";
    } elseif ($step !== null) {
        echo "   $label → 추가 인증 필요: {$step['acr_values']} ({$step['max_age']}초 안 인증)\n";
    } else {
        echo "   $label → 거부 " . implode(',', $d['context']['reason_codes'] ?? []) . "\n";
    }
}

function fake_token(string $sub, string $acr): string
{
    global $PEP;
    return (string) http_json('GET', "$PEP/fake/token?sub=$sub&acr=$acr")['id_token'];
}

function main(): int
{
    $tok = env('ZTOP_ID_TOKEN');
    $strong = env('ZTOP_ID_TOKEN_STEPUP');
    if (env('ZTOP_FAKE') === '1') {
        [$tok, $strong] = [fake_token('u-1024', 'loa2'), fake_token('u-1024', 'loa3')];
    }
    if ($tok === '') {
        fwrite(STDERR, "ZTOP_ID_TOKEN (통합 로그인 ID 토큰)이 필요합니다\n");
        return 2;
    }
    echo "K-ZTOP 호출 샘플 - P1 REST 직접 호출 (PHP)\n";
    echo '① 인증: 사용자 ' . sub_of($tok) . " 의 ID 토큰을 판단 요청에 넣습니다\n";
    echo "② 권한 확인\n";
    $tokS = $tok; // ③에서 민감(S)을 다시 물을 토큰: 추가 인증으로 열렸으면 더 강한 토큰
    foreach (['O' => '공개(O)', 'S' => '민감(S)', 'C' => '기밀(C)'] as $grade => $label) {
        $d = evaluate($tok, $grade);
        show($label, $d);
        if (empty($d['decision']) && step_up($d) !== null && $strong !== '') {
            echo "   → 더 강한 인증으로 다시 로그인한 토큰으로 다시 묻습니다\n";
            $again = evaluate($strong, $grade);
            show($label, $again);
            if ($grade === 'S' && !empty($again['decision'])) {
                $tokS = $strong;
            }
        }
    }
    $wait = (int) env('ZTOP_WAIT', '60');
    $first = evaluate($tokS, 'S');
    echo "③ 차단: 같은 요청(민감 S)을 1초마다 다시 묻습니다(최대 {$wait}초). 위험 신호가 오면 막힙니다\n";
    if (empty($first['decision'])) {
        echo "   민감(S)이 처음부터 허용되지 않아 차단을 볼 수 없습니다(기기 id ZTOP_DEVICE_ID·인증 수준 확인)\n";
        return 4;
    }
    for ($i = 0; $i < $wait; $i++) {
        $d = evaluate($tokS, 'S');
        if (empty($d['decision'])) {
            show('민감(S)', $d);
            return 0;
        }
        sleep(1);
    }
    echo "   제한 시간 안에 차단되지 않았습니다\n";
    return 3;
}

try {
    exit(main());
} catch (Throwable $e) {
    fwrite(STDERR, '판단 요청 실패: ' . $e->getMessage() . "\n");
    exit(1);
}

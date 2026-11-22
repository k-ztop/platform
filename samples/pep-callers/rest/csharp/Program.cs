// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-21
// Purpose: PEP caller sample in C# (.NET 8, base class library only) that sends AuthZEN evaluation requests to the PEP Agent.

// P1 REST 직접 호출 (C#, .NET 8 기본 라이브러리만: HttpClient·System.Text.Json) - AuthZEN 1.0 POST /access/v1/evaluation 을 PEP Agent에 보낸다.
// 세 기능을 한 흐름으로: ① 인증(ID 토큰을 넘김, 부족하면 추가 인증) ② 권한 확인(공개·민감·기밀) ③ 차단(위험 신호 뒤 같은 요청이 막힘).
//
//   ZTOP_PEP_URL=http://127.0.0.1:8280 ZTOP_ID_TOKEN=… ZTOP_ID_TOKEN_STEPUP=… ZTOP_DEVICE_ID=… dotnet run
//
// 실제 설치에서는 PDP가 토큰을 검증한다. 시험용 가짜 플랫폼은 ZTOP_FAKE=1 이면 /fake/token 에서 토큰을 받는다.
// ASP.NET Core 앱에서는 같은 Evaluate()를 미들웨어(또는 IAuthorizationHandler)에서 부르고, 거부면 403·추가 인증이면 다시 로그인으로 보낸다.

using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

Console.OutputEncoding = Encoding.UTF8;

string Env(string k, string def = "") => Environment.GetEnvironmentVariable(k) is { Length: > 0 } v ? v : def;

var pep = Env("ZTOP_PEP_URL", "http://127.0.0.1:8280").TrimEnd('/');
var prefix = Env("ZTOP_RESOURCE_PREFIX", "/demo/pages/");
var device = Env("ZTOP_DEVICE_ID"); // 실제 설치: 민감·기밀은 기기 상태를 본다(없으면 DENY_DEVICE)
using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(5) };

// subject.id 를 채우려고 토큰 내용에서 sub 만 읽는다(검증은 PDP).
string SubOf(string token)
{
    var p = token.Split('.');
    if (p.Length < 2) return "";
    try
    {
        var b64 = p[1].Replace('-', '+').Replace('_', '/');
        b64 = b64.PadRight(b64.Length + (4 - b64.Length % 4) % 4, '=');
        return JsonNode.Parse(Convert.FromBase64String(b64))?["sub"]?.GetValue<string>() ?? "";
    }
    catch (Exception e) when (e is FormatException or JsonException)
    {
        return "";
    }
}

async Task<JsonNode> Evaluate(string token, string grade)
{
    var props = new JsonObject { ["id_token"] = token };
    if (device != "") props["device_id"] = device;
    var body = new JsonObject
    {
        ["subject"] = new JsonObject { ["type"] = "user", ["id"] = SubOf(token), ["properties"] = props },
        ["resource"] = new JsonObject { ["type"] = "web_page", ["id"] = prefix + grade, ["properties"] = new JsonObject { ["n2sf_grade"] = grade } },
        ["action"] = new JsonObject { ["name"] = "read" },
    };
    using var res = await http.PostAsync(pep + "/access/v1/evaluation", new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json"));
    if ((int)res.StatusCode != 200) throw new HttpRequestException($"HTTP {(int)res.StatusCode}");
    return JsonNode.Parse(await res.Content.ReadAsStringAsync())!;
}

bool Allowed(JsonNode d) => d["decision"]?.GetValue<bool>() == true;

IEnumerable<JsonNode> Obligations(JsonNode d) => d["context"]?["obligations"]?.AsArray().OfType<JsonNode>() ?? [];

// 추가 인증 의무(step_up)의 params, 없으면 null
JsonNode? StepUp(JsonNode d) => Obligations(d).Where(o => (string?)o["type"] == "step_up").Select(o => o["params"] ?? new JsonObject()).FirstOrDefault();

void Show(string label, JsonNode d)
{
    var obl = Obligations(d).Select(o => (string?)o["type"]).Where(t => t != "step_up").ToList();
    var step = StepUp(d);
    if (Allowed(d)) Console.WriteLine($"   {label} → 허용" + (obl.Count > 0 ? $" (의무: {string.Join(", ", obl)})" : ""));
    else if (step != null) Console.WriteLine($"   {label} → 추가 인증 필요: {step["acr_values"]} ({step["max_age"]}초 안 인증)");
    else Console.WriteLine($"   {label} → 거부 " + string.Join(",", d["context"]?["reason_codes"]?.AsArray().Select(r => (string?)r) ?? []));
}

async Task<string> FakeToken(string sub, string acr) =>
    JsonNode.Parse(await http.GetStringAsync($"{pep}/fake/token?sub={sub}&acr={acr}"))?["id_token"]?.GetValue<string>() ?? "";

try
{
    var tok = Env("ZTOP_ID_TOKEN");
    var strong = Env("ZTOP_ID_TOKEN_STEPUP");
    if (Env("ZTOP_FAKE") == "1") (tok, strong) = (await FakeToken("u-1024", "loa2"), await FakeToken("u-1024", "loa3"));
    if (tok == "")
    {
        Console.Error.WriteLine("ZTOP_ID_TOKEN (통합 로그인 ID 토큰)이 필요합니다");
        return 2;
    }
    Console.WriteLine("K-ZTOP 호출 샘플 - P1 REST 직접 호출 (C#)");
    Console.WriteLine($"① 인증: 사용자 {SubOf(tok)} 의 ID 토큰을 판단 요청에 넣습니다");
    Console.WriteLine("② 권한 확인");
    var tokS = tok; // ③에서 민감(S)을 다시 물을 토큰: 추가 인증으로 열렸으면 더 강한 토큰
    foreach (var (grade, label) in new[] { ("O", "공개(O)"), ("S", "민감(S)"), ("C", "기밀(C)") })
    {
        var d = await Evaluate(tok, grade);
        Show(label, d);
        if (!Allowed(d) && StepUp(d) != null && strong != "")
        {
            Console.WriteLine("   → 더 강한 인증으로 다시 로그인한 토큰으로 다시 묻습니다");
            var again = await Evaluate(strong, grade);
            Show(label, again);
            if (grade == "S" && Allowed(again)) tokS = strong;
        }
    }
    var wait = int.Parse(Env("ZTOP_WAIT", "60"));
    var first = await Evaluate(tokS, "S");
    Console.WriteLine($"③ 차단: 같은 요청(민감 S)을 1초마다 다시 묻습니다(최대 {wait}초). 위험 신호가 오면 막힙니다");
    if (!Allowed(first))
    {
        Console.WriteLine("   민감(S)이 처음부터 허용되지 않아 차단을 볼 수 없습니다(기기 id ZTOP_DEVICE_ID·인증 수준 확인)");
        return 4;
    }
    for (var i = 0; i < wait; i++)
    {
        var d = await Evaluate(tokS, "S");
        if (!Allowed(d))
        {
            Show("민감(S)", d);
            return 0;
        }
        await Task.Delay(1000);
    }
    Console.WriteLine("   제한 시간 안에 차단되지 않았습니다");
    return 3;
}
catch (Exception e) when (e is HttpRequestException or TaskCanceledException or JsonException)
{
    Console.Error.WriteLine("판단 요청 실패: " + e.Message);
    return 1;
}

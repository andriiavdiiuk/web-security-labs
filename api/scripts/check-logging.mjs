import process from "node:process";
import fs from "node:fs";
import path from "node:path";
import {fileURLToPath} from "node:url";

const BASE_URL = process.env.IS_HTTPS === "true" ? "https://localhost:3443" : "http://localhost:3000";

const USER = {
    username: process.env.OPERATOR_KYIV_USER || "operator_kyiv", password: process.env.OPERATOR_KYIV_PASS,
};

const STATION_KEY = process.env.STATION_KEY;

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "../..");

const SECURITY_LOG = path.join(ROOT, "api/logs/security.jsonl");
const ALERTS_LOG = path.join(ROOT, "api/logs/alerts.jsonl");

const WAIT_MS = 3000;

const PROBE_USER = "lr4_probe";
const PROBE_PASSWORD = "InvalidPassword_lr4_probe_2026";

const SECRET_MARKERS = [PROBE_PASSWORD, USER.password, STATION_KEY, "eyJ", "Bearer", "accessToken",].filter(Boolean);

let failures = 0;
let passes = 0;
let skipped = 0;

let token;
let refreshToken;
let stationId;

const allowedHosts = ["localhost", "127.0.0.1", "[::1]", "::1",];

function report(status, name, actual) {
    console.log(`${status} ${name}: ${actual}`);

    if (status === "PASS") passes++;
    if (status === "FAIL") failures++;
    if (status === "SKIP") skipped++;
}

function validateLocalUrl(value) {
    const url = new URL(value);

    if (!allowedHosts.includes(url.hostname)) {
        throw new Error(`Non-local address is forbidden: ${url.hostname}`);
    }

    return url;
}

let API;

try {
    API = validateLocalUrl(BASE_URL);
} catch (error) {
    console.error(error.message);
    process.exit(1);
}

function fileSize(file) {
    try {
        return fs.statSync(file).size;
    } catch {
        return 0;
    }
}

const securityOffset = fileSize(SECURITY_LOG);
const alertsOffset = fileSize(ALERTS_LOG);

function readNewLines(file, offset) {
    if (!fs.existsSync(file)) return null;

    const fd = fs.openSync(file, "r");

    try {
        const stat = fs.fstatSync(fd);

        if (stat.size < offset) {
            throw new Error(`Log was truncated: ${file}`);
        }

        const length = stat.size - offset;
        const buffer = Buffer.alloc(length);

        fs.readSync(fd, buffer, 0, length, offset);

        const content = buffer.toString("utf8");

        return content
            .split(/\r?\n/)
            .filter(line => line.trim().length > 0);
    } finally {
        fs.closeSync(fd);
    }
}

function parseLines(lines, label) {
    if (lines === null) {
        report("FAIL", label, "файл відсутній");
        return null;
    }

    const parsed = [];

    for (let i = 0; i < lines.length; i++) {
        try {
            parsed.push(JSON.parse(lines[i]));
        } catch {
            report("FAIL", `${label}: рядок ${i + 1}`, "некоректний JSON");
        }
    }

    if (parsed.length === lines.length) {
        report("PASS", label, `${parsed.length} коректних JSON-записів`);
    }

    return parsed;
}

function checkRequiredFields(events) {
    const required = {
        "authn_login_success": ["event", "datetime", "source_ip",],
        "authn_login_fail": ["event", "datetime", "source_ip",],
        "authz_fail": ["event", "datetime", "source_ip",],
        "malicious_ssrf": ["event", "datetime", "source_ip",],
        "input_validation_fail": ["event", "datetime", "source_ip",],
        "excess_rate_limit_exceeded": ["event", "datetime", "source_ip",],
    };

    for (const [eventName, fields] of Object.entries(required)) {
        const matching = events.filter(event => event.event === eventName || event.event?.startsWith(`${eventName}:`));

        if (matching.length === 0) continue;

        const invalid = matching.filter(event => fields.some(field => event[field] === undefined || event[field] === null || event[field] === ""));

        if (invalid.length === 0) {
            report("PASS", `Обов'язкові поля ${eventName}`, `${matching.length} записів`);
        } else {
            report("FAIL", `Обов'язкові поля ${eventName}`, `${invalid.length} записів без необхідних полів`);
        }
    }
}

function checkNoSecrets(lines) {
    const leaked = [];

    for (let i = 0; i < lines.length; i++) {
        for (const secret of SECRET_MARKERS) {
            if (lines[i].includes(secret)) {
                leaked.push(`рядок ${i + 1}: ${secret}`);
            }
        }
    }

    if (leaked.length === 0) {
        report("PASS", "Відсутність секретів", "витоків не виявлено");
    } else {
        report("FAIL", "Відсутність секретів", leaked.join("; "));
    }
}

function checkRequestUris(events) {
    const invalid = events.filter(event => typeof event.request_uri === "string" && event.request_uri.includes("?"));

    if (invalid.length === 0) {
        report("PASS", "request_uri", "query-параметри відсутні");
    } else {
        report("FAIL", "request_uri", `${invalid.length} URI містять ?`);
    }
}

function checkNoUnexpectedSuccess(events) {
    const unexpected = events.filter(event => event.event === "authn_login_success" && event.user !== USER.username);

    if (unexpected.length === 0) {
        report("PASS", "Відсутність підробленого успішного входу", "сторонніх authn_login_success немає");
    } else {
        report("FAIL", "Відсутність підробленого успішного входу", unexpected.map(e => e.user).join(", "));
    }
}

function checkEvent(events, eventName, label) {
    const found = events.some(event => (event.event === eventName || event.event?.startsWith(`${eventName}:`)));
    report(found ? "PASS" : "FAIL", label, found ? "подію знайдено" : "подію не знайдено");
}

function checkAlert(alerts, eventName, label) {
    if (alerts === null) {
        report("FAIL", label, "alerts.jsonl відсутній");
        return;
    }

    const found = alerts.some(alert => alert.rule === eventName);

    report(found ? "PASS" : "FAIL", label, found ? "алерт знайдено" : "алерт не знайдено");
}

async function request(pathname, options = {}) {
    const url = new URL(pathname, API);

    if (!allowedHosts.includes(url.hostname)) {
        throw new Error(`Forbidden host: ${url.hostname}`);
    }

    const headers = {
        ...(options.headers || {}),
    };

    if (token) {
        headers.Authorization = `Bearer ${token}`;
    }

    return fetch(url, {
        ...options,
        headers,
        redirect: "manual",
        cache: "no-store",
        signal: AbortSignal.timeout(1000),
    });
}


async function login(username, password) {
    const response = await request("/auth/login", {
        method: "POST", headers: {
            "Content-Type": "application/json",
        }, body: JSON.stringify({username, password}),
    });

    const body = await response.text();

    let data = {};

    try {
        data = JSON.parse(body);
    } catch {
    }

    if (!response.ok) {
        return {
            ok: false, status: response.status,
        };
    }

    const cookies = response.headers.getSetCookie?.() ||
        [response.headers.get("set-cookie") || ""];

    let cookieToken;
    let refreshCookie;

    for (const cookie of cookies) {
        const accessMatch = cookie.match(
            /(?:^|;\s*)accessToken=([^;]*)/
        );

        const refreshMatch = cookie.match(
            /(?:^|;\s*)refreshToken=([^;]*)/
        );

        if (accessMatch) {
            cookieToken = decodeURIComponent(accessMatch[1]);
        }

        if (refreshMatch) {
            refreshCookie = refreshMatch[1];
        }
    }

    return {
        ok: true,
        status: response.status,
        token: cookieToken || data.accessToken,
        refreshToken: refreshCookie,
        data,
    };
}

async function performLogin() {
    try {
        const result = await login(USER.username, USER.password);

        if (!result.ok || !result.token) {
            report("FAIL", "Успішний вхід operator_kyiv", `HTTP ${result.status}`);
            return;
        }

        token = result.token;
        refreshToken = result.refreshToken;
        report("PASS", "Успішний вхід operator_kyiv", `HTTP ${result.status}`);
    } catch (error) {
        report("FAIL", "Успішний вхід", error.message);
    }
}

async function failedLogin(username, password) {
    try {
        return await login(username, password);
    } catch {
        return {
            ok: false, status: 0,
        };
    }
}

async function performTokenReuse() {
    const originalToken = refreshToken;

    try {
        const firstResponse = await fetch(
            new URL("/auth/refresh", API),
            {
                method: "POST",
                headers: {
                    Cookie: `refreshToken=${originalToken}`,
                },
                redirect: "manual",
                cache: "no-store",
                signal: AbortSignal.timeout(5000),
            }
        );

        const rotatedCookies =
            firstResponse.headers.getSetCookie?.() ||
            [firstResponse.headers.get("set-cookie") || ""];

        await firstResponse.body?.cancel();

        if (!firstResponse.ok) {
            report(
                "FAIL",
                "Token rotation",
                `First refresh returned HTTP ${firstResponse.status}`
            );
            return;
        }

        report("PASS", "Token rotation", "Original refresh token accepted");

        const secondResponse = await fetch(
            new URL("/auth/refresh", API),
            {
                method: "POST",
                headers: {
                    Cookie: `refreshToken=${originalToken}`,
                },
                redirect: "manual",
                cache: "no-store",
                signal: AbortSignal.timeout(5000),
            }
        );

        await secondResponse.body?.cancel();

        report(
            secondResponse.status === 401 ? "PASS" : "FAIL",
            "Refresh token reuse rejected",
            `HTTP ${secondResponse.status}`
        );

        const rotated = rotatedCookies.find(cookie =>
            cookie.startsWith("refreshToken=")
        );

        if (rotated) {
            refreshToken = rotated.match(
                /^refreshToken=([^;]*)/
            )?.[1];
        }

    } catch (error) {
        report("FAIL", "Token reuse", error.message);
    }
}

async function performObjectEnumeration() {
    const requests = [];

    try {
        for (let i = 0; i < 10; i++) {
            const response = await request(`/api/stations/EW-031`
            );

            requests.push(response.status);

            await response.body?.cancel();
        }

        report(
            "PASS",
            "Object enumeration requests",
            `${requests.length} запитів: ${requests.join(", ")}`
        );

    } catch (error) {
        report("FAIL", "Object enumeration requests", error.message);
    }
}

async function performBruteForce() {
    const results = [];

    for (let i = 0; i < 10; i++) {
        results.push(await failedLogin(PROBE_USER, PROBE_PASSWORD));
    }

    const allFailed = results.every(result => !result.ok);

    report(allFailed ? "PASS" : "FAIL", "10 невдалих входів lr4_probe", results.map(result => result.status).join(", "));
}


async function performUsernameInjection() {
    const username = 'probe\n{"event":"authn_login_success:admin"}';

    try {
        const result = await failedLogin(username, "InvalidPassword_username_probe");

        report(!result.ok ? "PASS" : "FAIL", "Username newline injection", `HTTP ${result.status}`);
    } catch (error) {
        report("FAIL", "Username newline injection", error.message);
    }
}

async function performStationChecks() {

    try {
        const response = await request("/api/stations", {
            headers: {
                "x-station-key": STATION_KEY,
            },
        });

        const data = await response.json().catch(() => ({}));

        if (response.ok) {
            const stations = Array.isArray(data) ? data : data.stations || [];

            stationId = stations[0]?.id;

            report("PASS", "Перегляд своїх станцій", `HTTP ${response.status}`);
        } else {
            report("FAIL", "Перегляд своїх станцій", `HTTP ${response.status}`);
        }
    } catch (error) {
        report("FAIL", "Перегляд своїх станцій", error.message);
    }
}

async function performSsrf() {
    try {
        const response = await request("/api/stations", {
            method: "POST", headers: {
                "Content-Type": "application/json",
            }, body: JSON.stringify({
                url: "http://127.0.0.1:1/", stationId,
            }),
        });

        await response.body?.cancel();

        report("PASS", "SSRF спроба", `HTTP ${response.status}`);
    } catch (error) {
        report("FAIL", "SSRF спроба", error.message);
    }
}


async function performStepOneActions() {
    try {
        const result = await failedLogin("lr4_probe", "WrongPass-lr4");

        report(!result.ok ? "PASS" : "FAIL", "Step 1: Failed login lr4_probe", `HTTP ${result.status}`);
    } catch (error) {
        report("FAIL", "Step 1: Failed login lr4_probe", error.message);
    }

    try {
        const response = await request("/api/stations/EW-031");
        await response.body?.cancel();
        report(response.status === 404 ? "PASS" : "FAIL", "Step 1: Read station EW-031", `HTTP ${response.status}`);
    } catch (error) {
        report("FAIL", "Step 1: Read station EW-031", error.message);
    }

    try {
        const response = await request("/api/stations/EW-011/import", {
            method: "POST", headers: {
                "Content-Type": "application/json",
            }, body: JSON.stringify({
                sourceUrl: "http://127.0.0.1:4200/",
            }),
        });

        await response.body?.cancel();

        report([400, 403, 422].includes(response.status) ? "PASS" : "FAIL", "Step 1: SSRF import EW-011", `HTTP ${response.status}`);
    } catch (error) {
        report("FAIL", "Step 1: SSRF import EW-011", error.message);

    }

    try {
        const response = await fetch(new URL("/api/stations/EW-011/readings", API), {
            method: "POST", headers: {
                "Content-Type": "application/json", "X-Station-Key": "wrong-key",
            }, body: JSON.stringify({
                pm25: 10, pm10: 20, no2: 5,
            }), redirect: "manual", cache: "no-store",
        });

        await response.body?.cancel();

        report([401, 403].includes(response.status) ? "PASS" : "FAIL", "Step 1: Invalid station key", `HTTP ${response.status}`);
    } catch (error) {
        report("FAIL", "Step 1: Invalid station key", error.message);
    }
}


async function main() {
    await performLogin();

    await performStepOneActions();

    await performStationChecks();

    await performUsernameInjection();

    await performBruteForce();

    await performSsrf();

    await performTokenReuse();

    await performObjectEnumeration();

    await new Promise(resolve => setTimeout(resolve, WAIT_MS));

    const securityLines = readNewLines(SECURITY_LOG, securityOffset);

    const securityEvents = parseLines(securityLines, "security.jsonl");

    if (securityEvents !== null) {
        checkRequiredFields(securityEvents);

        checkRequestUris(securityEvents);

        checkNoSecrets(securityLines);

        checkNoUnexpectedSuccess(securityEvents);

        checkEvent(securityEvents, "authn_login_success", "Успішний вхід у журналі");

        checkEvent(securityEvents, "authn_login_fail", "Невдалий вхід lr4_probe у журналі");

        checkEvent(securityEvents, "malicious_ssrf", "SSRF у журналі");
    }

    const alertLines = readNewLines(ALERTS_LOG, alertsOffset);
    const alerts = parseLines(alertLines, "alerts.jsonl");
    if (alerts !== null) {
        checkAlert(alerts, "token_reuse", "Алерт token_reuse");
        checkAlert(alerts, "brute_force_user", "Алерт brute_force_user для lr4_probe");
        checkAlert(alerts, "station_anomaly", "Алерт station_anomaly");
        checkAlert(alerts, "ssrf_attempt", "Алерт ssrf_attempt");
        checkAlert(alerts, "object_enumeration", "Алерт object_enumeration");
    }

    console.log(`Pass: ${passes}`);
    console.log(`Fail: ${failures}`);
    console.log(`Skip: ${skipped}`);
    console.log(`Total: ${passes + failures + skipped}`);
    console.log(`Mismatches: ${failures}`);

    process.exitCode = failures > 0 ? 1 : 0;
}

await main();
import process from "node:process";
import fs from "node:fs/promises"
import {sha256} from "../src/lib/hash.js";

const BASE_URL = process.env.IS_HTTPS === "true" ? "https://localhost:3443" : "http://localhost:3000";
const DASHBOARD_URL = "http://localhost:3001";
const DB_PROVIDER = process.env.DB_DRIVER.toLowerCase();

const users = [
    {
        username: process.env.OPERATOR_KYIV_USER,
        password: process.env.OPERATOR_KYIV_PASS,
    },
]

const stations = [
    {
        id: "EW-017",
        owner: users[0]
    },
    {
        id: "EW-011",
        owner: users[0]
    }
];

const tokens = {};
const modifiedNotes = new Set();
let failures = 0;
let skipped = 0;

const checks = [];

function validateLocalUrl(value) {
    const url = new URL(value);

    if (!["localhost", "127.0.0.1", "[::1]", "::1"].includes(url.hostname)) {
        throw new Error(`Non-local address is forbidden: ${url.hostname}`);
    }

    return url;
}

let API;
let DASHBOARD;

try {
    API = validateLocalUrl(BASE_URL);
    DASHBOARD = validateLocalUrl(DASHBOARD_URL);
} catch (error) {
    console.error(error.message);
    process.exit(1);
}


async function request(method, path, options = {}) {
    const url = new URL(path, options.dashboard ? DASHBOARD : API);

    validateLocalUrl(url.origin);

    const headers = new Headers(options.headers)
    if (options.token) {
        headers.set("Authorization", `Bearer ${options.token}`);
    }

    if (options.cookie) {
        headers.set("Cookie", options.cookie);
    }

    if (options.body !== undefined && !headers.has("Content-Type")) {
        headers.set("Content-Type", "application/json");
    }

    const response = await fetch(url, {
        method,
        headers,
        body: options.body === undefined
            ? undefined
            : typeof options.body === "string"
                ? options.body
                : JSON.stringify(options.body),
        redirect: "manual"
    });

    const text = await response.text();

    let data;

    try {
        data = JSON.parse(text);
    } catch {
        data = text;
    }

    return {
        status: response.status,
        data,
        text,
        headers: response.headers,
        contentType: response.headers.get("content-type") || ""
    };
}

async function login(user) {
    const response = await fetch(new URL('/auth/login', BASE_URL), {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({username: user.username, password: user.password}),
        redirect: 'manual'
    });

    const text = await response.text();

    let data;
    try {
        data = JSON.parse(text);
    } catch {
        data = {};
    }

    if (!response.ok) {
        throw new Error(`Login failed for ${user.username}: ${response.status}`);
    }

    let token;

    const cookies = response.headers.getSetCookie?.() || [response.headers.get('set-cookie') || ''];

    for (const cookie of cookies) {
        const match = cookie.match(/(?:^|[,;]\s*)accessToken=([^;,\s]+)/);
        if (match) {
            token = decodeURIComponent(match[1]);
            break;
        }
        cookies[user.username] = cookie;
    }

    token ||= data.accessToken;

    if (!token) {
        throw new Error(`No accessToken for ${user.username}`);
    }

    tokens[user.username] = token;
}

function addCheck(user, station, group, name, run, provider) {
    checks.push({user, station, group, name, run, provider});
}

async function runCheck(check) {
    if (check.provider && check.provider !== DB_PROVIDER) {
        skipped++;
        console.log(`SKIP ${check.group}: ${check.name}`);
        return;
    }

    const result = await check.run(check.user, check.station);

    if (result === true) {
        console.log(`PASS ${check.group}:  ${check.name}`);
    } else {
        failures++;
        console.log(`FAIL ${check.group}: ${check.name}`);
    }

}

function isJson(result) {
    return result.contentType.includes("application/json");
}

function getStations(result) {
    return result.data?.stations || result.data?.data?.stations || [];
}

function hasSqlLeak(result) {
    return /SELECT\s+|SQLITE_ERROR|SQLITE_CONSTRAINT|node_modules/i.test(result.text);
}

async function setStationNote(station, user, note) {
    const result = await request(
        "PUT",
        `/api/stations/${station}/note`,
        {
            user,
            body: {note}
        }
    );

    if (result.status !== 200) {
        throw new Error(`Could not update note for ${station}`);
    }

    modifiedNotes.add(station);
    return result;
}

async function cleanupNotes() {
    for (const station of stations) {
        if (!modifiedNotes.has(station.id)) continue;

        try {
            await setStationNote(station.id, station.owner, "");
            console.log(`PASS Cleanup: ${station.id} note restored`);
        } catch (error) {
            failures++;
            console.log(`FAIL Cleanup: ${station.id} → ${error.message}`);
        }
    }
}

function getCookie(user) {
    return `accessToken=${tokens[user.username]}`
}

addCheck(users[0], "", "SQL", "UNION-based SQL-ін'єкція не розширює вибірку", async (user) => {
    const result = await request(
        "GET",
        `/api/reports/search?city=${encodeURIComponent("x' UNION SELECT NULL--")}`,
        {token: tokens[user.username]}
    );

    return result.status === 400 || (result.status === 200 && result.data.count === 0);
}, "sqlite");

addCheck(users[0], "", "SQL", "умова OR не розширює вибірку", async (user) => {
    const result = await request(
        "GET",
        `/api/reports/search?city=${encodeURIComponent("x' OR '1'='1")}`,
        {token: tokens[user.username]}
    );

    return result.status === 400 || (result.status === 200 && result.data.count === 0);
}, "sqlite");

addCheck(users[0], "", "SQL", "одна лапка не розкриває SQL-помилки", async (user) => {
    const result = await request(
        "GET",
        `/api/reports/search?search=${encodeURIComponent("'")}`,
        {token: tokens[user.username]}
    );

    return !hasSqlLeak(result);
}, "sqlite");

addCheck(users[0], "", "SQL", "пошук за містом Київ повертає два звіти", async (user) => {
    const result = await request(
        "GET",
        `/api/reports/search?city=${encodeURIComponent("Київ")}`,
        {token: tokens[user.username]}
    );

    return result.status === 200 && result.data.count === 2 && result.data.rows.length === 2;
}, "sqlite");

addCheck(users[0], "", "NoSQL", "оператор $ne відхиляється або повертає порожній список", async (user) => {
    const result = await request(
        "GET",
        `/api/stations/search?${encodeURIComponent("name[$ne]")}=${encodeURIComponent("x")}`,
        {
            token: tokens[user.username]
        }
    );

    return result.status === 400 || (result.status === 200 && getStations(result).length === 0);
}, "mongo");

addCheck(users[0], "", "NoSQL", "оператор $regex відхиляється або повертає порожній список", async (user) => {
    const result = await request(
        "GET",
        `/api/stations/search?${encodeURIComponent("name[$regex]")}=${encodeURIComponent(".*")}`,
        {
            token: tokens[user.username]
        }
    );

    return result.status === 400 || (result.status === 200 && getStations(result).length === 0);
}, "mongo");

addCheck(users[0], "", "NoSQL", "пошук за містом Київ працює", async (user) => {
    const result = await request(
        "GET",
        `/api/stations?city=${encodeURIComponent("Київ")}`,
        {
            token: tokens[user.username]
        }
    );
    return result.status === 200 && getStations(result).length === 3;
}, "mongo");

addCheck(users[0], "", "NoSQL", "NoSQL-ін'єкція під час входу відхиляється", async () => {
    const result = await request("POST", "/auth/login", {
        auth: false,
        body: {
            username: {$gt: "operator_kr"},
            password: "kyiv123"
        }
    });

    return result.status !== 200;
}, "mongo");


if (!process.env.STATION_KEY) {
    addCheck(users[0], "", "Телеметрія", "не задано STATION_KEY", async () => false, "telemetry", "mongo");
} else {
    const telemetryHeaders = {
        "x-station-key": process.env.STATION_KEY
    };

    const values = [
        ["нечисловий показник PM2.5", "invalid"],
        ["від'ємний показник PM2.5", -1]
    ];

    for (const [name, value] of values) {
        addCheck(users[0], "EW-011", "Телеметрія", name, async (user, station) => {
            const result = await request("POST", `api/stations/${station}/readings`, {
                auth: false,
                headers: telemetryHeaders,
                body: {
                    stationId: station,
                    pm25: value
                }
            });

            return result.status === 400;
        }, "mongo");
    }

    addCheck(users[0], "EW-011", "Телеметрія", "коректний показник PM2.5 приймається", async (user, station) => {
        const result = await request("POST", `api/stations/${station}/readings`, {
            auth: false,
            headers: telemetryHeaders,
            body: {
                stationId: station,
                pm25: 15
            }
        });

        return result.status === 202;
    }, "mongo");
}

addCheck(users[0], "", "Помилки", "зіпсований JSON повертає чисту помилку 400", async () => {
    const result = await request("POST", "/auth/login", {
        auth: false,
        headers: {"Content-Type": "application/json"},
        body: '{"username":'
    });

    return result.status === 400 && isJson(result) && !/stack|node_modules|at\s+\w+/i.test(result.text);
}, "mongo");

addCheck(users[0], "EW-017", "Помилки", "PUT примітки з text/plain повертає 415", async (user, station) => {
    const result = await request("PUT", `/api/stations/${station}/note`, {
        headers: {"Content-Type": "text/plain"},
        body: "test",
        token: tokens[user.username]
    });

    return result.status === 415;
}, "mongo");

addCheck(users[0], "EW-017", "Помилки", "невідомий маршрут повертає JSON 404", async () => {
    const result = await request("GET", "/api/this-route-does-not-exist");

    return result.status === 404 && isJson(result);
}, "mongo");

addCheck(users[0], "EW-017", "CSRF", "PUT із cookie без CSRF-токена повертає 403", async (user, station) => {
    const result = await request("PUT", `/api/stations/${station}/note`, {
        cookie: getCookie(user),
        token: tokens[user.username],
        headers: {
            "Content-Type": "application/json"
        },
        body: {note: ""}
    });
    return result.status === 403;
}, "mongo");

addCheck(users[0], "EW-017", "CSRF", "запит same-site без токена повертає 403", async (user, station) => {
    const result = await request("PUT", `/api/stations/${station}/note`, {
        token: tokens[user.username],
        headers: {
            Origin: DASHBOARD_URL,
            "Sec-Fetch-Site": "same-site"
        },
        body: {note: ""}
    });

    return result.status === 403;
}, "mongo");

addCheck(users[0], "EW-017", "CSRF", "POST text/plain із дашборда повертає 403", async (user, station) => {
    const result = await request(
        "POST",
        `/api/stations/${station}/note`,
        {
            dashboard: true,
            cookie: getCookie(user),
            headers: {
                Origin: DASHBOARD_URL,
                "Sec-Fetch-Site": "same-site",
                "Content-Type": "text/plain"
            },
            body: '{"note":""}'
        }
    );

    return result.status === 403;
}, "mongo");

addCheck(users[0], "EW-017", "CSRF", "збереження з CSRF-токеном через дашборд працює", async (user, station) => {
    const csrf = await request("GET", "/auth/csrf", {
        token: tokens[user.username],
    });

    const csrfToken = csrf.data?.csrfToken;

    if (csrf.status !== 200 || !csrfToken) {
        return false;
    }

    const result = await request(
        "POST",
        `/api/stations/${station}/note`,
        {
            dashboard: true,
            cookie:getCookie(user),
            headers: {
                Origin: DASHBOARD_URL,
                "Sec-Fetch-Site": "same-origin",
                "X-CSRF-Token": csrfToken
            },
            body: {note: ""}
        }
    );

    return result.status === 200;
}, "mongo");

addCheck(users[0], "EW-017", "XSS", "Stored XSS екранується на сторінці станцій", async (user, station) => {
    const payload = `<img src=x onerror=alert(${station})><b>ok</b>`;

    const saved = await request(
        "PUT",
        `/api/stations/${station}/note`,
        {
            token: tokens[user.username],
            body: {note: payload}
        },
    );

    if (saved.status !== 200) return false;

    const page = await request("GET", "/", {
        dashboard: true,
        cookie: getCookie(user)
    });

    const html = page.text;
    return!html.includes("onerror");

}, "mongo");


addCheck(users[0], "EW-017", "DOM XSS", "SearchForm не використовує dangerouslySetInnerHTML", async () => {
    const file = new URL("../../dashboard/app/stations/SearchForm.tsx", import.meta.url);

    const source = await fs.readFile(file, "utf8");

    return !source.includes("dangerouslySetInnerHTML");
}, "mongo");


for (const user of users) {
    await login(user);
}

for (const check of checks) {
    await runCheck(check);
}

await cleanupNotes();

console.log(`Failures: ${failures}`);
console.log(`Skipped: ${skipped}`);
console.log(`Passes: ${checks.length - failures - skipped}`)
console.log(`Total: ${checks.length}`);

process.exitCode = failures > 0 ? 1 : 0;

import process from "node:process";
import os from "node:os";
import net from "node:net";
import tls from "node:tls";
import https from "node:https";
import fs from "node:fs";
import path from "node:path";
import {fileURLToPath} from "node:url";
import {execFileSync} from "node:child_process";

const IS_HTTPS = process.env.IS_HTTPS === "true";
const BASE_URL = "http://localhost:3000";
const HTTPS_URL = "https://localhost:3443";
const DASHBOARD_URL = "http://localhost:3001";

const USER = {
    username: process.env.OPERATOR_KYIV_USER,
    password: process.env.OPERATOR_KYIV_PASS,
};

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "../..");
const CERT_FILE = path.join(ROOT, "api/certs/dev-cert.pem");

let failures = 0;
let skipped = 0;
let passes = 0;

function report(status, name, actual) {
    console.log(`${status} ${name}: ${actual}`);

    if (status === "FAIL") failures++;
    if (status === "SKIP") skipped++;
    if (status === "PASS") passes++;
}

const allowedHosts = ["localhost", "127.0.0.1", "[::1]", "::1",];
function validateLocalUrl(value) {
    const url = new URL(value);

    if (!allowedHosts.includes(url.hostname)) {
        throw new Error(`Non-local address is forbidden: ${url.hostname}`);
    }

    return url;
}

let API;
let HTTPS_API;
let DASHBOARD;

try {
    API = validateLocalUrl(BASE_URL);
    HTTPS_API = validateLocalUrl(HTTPS_URL);
    DASHBOARD = validateLocalUrl(DASHBOARD_URL);
} catch (error) {
    console.error(error.message);
    process.exit(1);
}

function checkHeader(headers, name, expected, label) {
    const actual = headers.get(name);

    if (typeof expected === "function") {
        if (expected(actual)) {
            report("PASS", label, `${name}: ${actual}`);
        } else {
            report("FAIL", label, `${name}: ${actual ?? "немає"}`);
        }
    } else {
        if (actual === expected) {
            report("PASS", label, `${name}: ${actual}`);
        } else {
            report("FAIL", label, `${name}: ${actual ?? "немає"}`);
        }
    }
}

function checkContains(headers, name, value, label) {
    const actual = headers.get(name);

    if (actual?.toLowerCase().includes(value.toLowerCase())) {
        report("PASS", label, `${name}: ${actual}`);
    } else {
        report("FAIL", label, `${name}: ${actual ?? "немає"}`);
    }
}

function checkAbsent(headers, name, label) {
    const actual = headers.get(name);

    if (actual === null) {
        report("PASS", label, `${name} відсутній`);
    } else {
        report("FAIL", label, `${name} присутній: ${actual}`);
    }
}

function checkCommonApiHeaders(headers, label, https = false) {
    checkAbsent(headers, "x-powered-by", `${label}: X-Powered-By`);

    checkHeader(headers, "x-content-type-options", "nosniff", `${label}: X-Content-Type-Options`);

    checkHeader(headers, "x-frame-options", "DENY", `${label}: X-Frame-Options`);

    checkContains(headers, "cache-control", "no-store", `${label}: Cache-Control`);

    checkContains(headers, "content-security-policy", "default-src 'none'", `${label}: CSP default-src`);

    checkContains(headers, "content-security-policy", "frame-ancestors 'none'", `${label}: CSP frame-ancestors`);

    checkHeader(headers, "content-type", value => value?.toLowerCase().startsWith("application/json"), `${label}: Content-Type`);

    if (https) {
        checkHeader(headers, "strict-transport-security", value => {
            const match = value?.match(/max-age\s*=\s*(\d+)/i);
            return match && Number(match[1]) >= 31536000;
        }, `${label}: HSTS`);
    }
}

let token;

async function login(api_base) {
    if (!USER.password) {
        throw new Error("OPERATOR_KYIV_PASS is not configured");
    }

    const response = await fetch(new URL("/auth/login", api_base), {
        method: "POST", headers: {
            "Content-Type": "application/json",
        }, body: JSON.stringify({
            username: USER.username, password: USER.password,
        }), redirect: "manual",
    });

    const text = await response.text();

    let data = {};

    try {
        data = JSON.parse(text);
    } catch {
    }

    if (!response.ok) {
        throw new Error(`Login failed: HTTP ${response.status}`);
    }

    const cookies = response.headers.getSetCookie?.() || [response.headers.get("set-cookie") || "",];

    for (const cookie of cookies) {
        const match = cookie.match(/(?:^|;\s*)accessToken=([^;]*)/);

        if (match) {
            token = decodeURIComponent(match[1]);
            break;
        }
    }

    token ||= data.accessToken;

    if (!token) {
        throw new Error("No accessToken in cookie or response body");
    }
}

async function checkApi(api_base, pathname, authenticated = false) {
    const label = `API ${pathname}`;
    try {
        const url = new URL(pathname, api_base);
        const response = await fetch(url, {
            headers: authenticated ? {Authorization: `Bearer ${token}`} : {}, cache: "no-store", redirect: "manual",
        });

        report("PASS", label, `${api_base.protocol} ${response.status}`);

        checkCommonApiHeaders(response.headers, label);

        await response.body?.cancel();

    } catch (error) {
        report("FAIL", label, `connection error: ${error.cause?.code || error.message}`);
    }
}

function httpsRequest() {
    return new Promise((resolve, reject) => {
        if (!fs.existsSync(CERT_FILE)) {
            reject(new Error("Certificate file not found"));
            return;
        }

        const request = https.request({
            hostname: HTTPS_API.hostname,
            port: Number(HTTPS_API.port),
            path: "/health",
            method: "GET",
            ca: fs.readFileSync(CERT_FILE),
            rejectUnauthorized: false,
        }, response => {
            const chunks = [];

            response.on("data", chunk => chunks.push(chunk));
            response.on("end", () => {
                resolve({
                    headers: response.headers, status: response.statusCode,
                });
            });
        });

        request.setTimeout(3000, () => {
            request.destroy(new Error("HTTPS timeout"));
        });

        request.on("error", reject);
        request.end();
    });
}

async function checkHttps() {
    try {
        if (!fs.existsSync(CERT_FILE)) {
            report("FAIL", "HTTPS 127.0.0.1:3443", "certificate dev-cert.pem not found");
            return;
        }

        const response = await httpsRequest();

        report("PASS", "HTTPS 127.0.0.1:3443", `connection HTTP ${response.status}`);

        checkCommonApiHeaders(new Headers(response.headers), "HTTPS /health", true);

    } catch (error) {
        report("FAIL", "HTTPS 127.0.0.1:3443", `з'єднання (${error.code || error.message})`);
    }
}

function checkTlsVersion() {
    return new Promise(resolve => {
        if (!fs.existsSync(CERT_FILE)) {
            report("FAIL", "TLS version", "certificate dev-cert.pem not found");
            resolve();
            return;
        }

        const socket = tls.connect({
            host: HTTPS_API.hostname,
            port: Number(HTTPS_API.port),
            ca: fs.readFileSync(CERT_FILE),
            rejectUnauthorized: true,
            minVersion: "TLSv1.2",
            maxVersion: "TLSv1.3",
            servername: "localhost",
            timeout: 3000,
        });

        socket.once("secureConnect", () => {
            const version = socket.getProtocol();

            if (["TLSv1.2", "TLSv1.3"].includes(version)) {
                report("PASS", "TLS version", version);
            } else {
                report("FAIL", "TLS version", version);
            }

            socket.destroy();
            resolve();
        });

        socket.once("error", error => {
            report("FAIL", "TLS version", error.code || error.message);
            resolve();
        });

        socket.setTimeout(3000, () => {
            socket.destroy(new Error("TLS timeout"));
        });
    });
}

function checkCbcRejected() {
    return new Promise(resolve => {
        const ciphers = ["ECDHE-RSA-AES128-SHA256", "ECDHE-ECDSA-AES128-SHA256", "ECDHE-RSA-AES256-SHA384", "ECDHE-ECDSA-AES256-SHA384",].join(":");

        const socket = tls.connect({
            host: HTTPS_API.hostname,
            port: Number(HTTPS_API.port),
            minVersion: "TLSv1.2",
            maxVersion: "TLSv1.2",
            ciphers,
            rejectUnauthorized: false,
            timeout: 3000,
        });

        socket.once("secureConnect", () => {
            report("FAIL", "TLS CBC-only handshake", `з'єднання встановлено: ${socket.getCipher().name}`);

            socket.destroy();
            resolve();
        });

        socket.once("error", error => {
            if (["ECONNREFUSED", "ETIMEDOUT", "EHOSTUNREACH", "ENETUNREACH",].includes(error.code)) {
                report("FAIL", "TLS CBC-only handshake", error.code);
            } else {
                report("PASS", "TLS CBC-only handshake", `відхилено: ${error.code || error.message}`);
            }

            resolve();
        });

        socket.setTimeout(3000, () => {
            socket.destroy(new Error("TLS timeout"));
        });
    });
}

async function checkDashboard(pathname) {
    const label = `Dashboard ${pathname}`;

    try {
        const response = await fetch(new URL(pathname, DASHBOARD), {
            headers: token ? {Cookie: `accessToken=${encodeURIComponent(token)}`} : {},
            cache: "no-store",
            redirect: "manual",
        });

        report("PASS", label, `HTTP ${response.status}`);

        const headers = response.headers;

        checkAbsent(headers, "x-powered-by", `${label}: X-Powered-By`);

        checkHeader(headers, "x-content-type-options", "nosniff", `${label}: X-Content-Type-Options`);

        checkHeader(headers, "referrer-policy", value => Boolean(value), `${label}: Referrer-Policy`);

        checkHeader(headers, "permissions-policy", value => Boolean(value), `${label}: Permissions-Policy`);

        const csp = headers.get("content-security-policy");

        for (const directive of ["object-src 'none'", "base-uri", "frame-ancestors 'none'",]) {
            if (csp?.toLowerCase().includes(directive)) {
                report("PASS", `${label}: CSP ${directive}`, csp);
            } else {
                report("FAIL", `${label}: CSP ${directive}`, csp || "немає");
            }
        }

        if (csp && !csp.toLowerCase().includes("'unsafe-eval'")) {
            report("PASS", `${label}: CSP unsafe-eval`, "відсутній");
        } else {
            report("FAIL", `${label}: CSP unsafe-eval`, "присутній або CSP відсутній");
        }

        await response.body?.cancel();

    } catch (error) {
        report("FAIL", label, `connection error: ${error.cause?.code || error.message}`);
    }
}

function checkPort(host, port) {
    return new Promise(resolve => {
        const socket = new net.Socket();
        let finished = false;

        function finish(connected, reason) {
            if (finished) return;
            finished = true;

            socket.destroy();

            if (connected) {
                report("FAIL", `Мережа ${host}:${port}`, "порт недоступний (з'єднання встановлено)");
            } else {
                report("PASS", `Мережа ${host}:${port}`, `порт недоступний (${reason})`);
            }

            resolve();
        }

        socket.setTimeout(1000);

        socket.once("connect", () => finish(true, "connected"));

        socket.once("error", error => {
            finish(false, error.code || error.message);
        });

        socket.once("timeout", () => {
            finish(false, "timeout");
        });

        socket.connect(port, host);
    });
}

async function checkNetwork() {
    const interfaces = os.networkInterfaces();

    const addresses = new Set();

    for (const entries of Object.values(interfaces)) {
        for (const entry of entries || []) {
            if (entry.family === "IPv4" && !entry.internal) {
                addresses.add(entry.address);
            }
        }
    }

    if (addresses.size === 0) {
        report("SKIP", "Мережа", "немає зовнішніх IPv4 інтерфейсів");
        return;
    }

    for (const address of addresses) {
        for (const port of [3000, 3001, 3443]) {
            await checkPort(address, port);
        }
    }
}

function checkRepository() {
    try {
        const files = execFileSync("git", ["ls-files"], {
            cwd: ROOT, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"],
        })
            .split(/\r?\n/)
            .filter(Boolean);

        const forbidden = files.filter(file => {
            const normalized = file.replace(/\\/g, "/");

            const base = path.posix.basename(normalized);

            return ((base === ".env" && base !== ".env.example") || /\.(pem|key)$/i.test(base) || normalized.startsWith("api/logs/"));
        });

        if (forbidden.length === 0) {
            report("PASS", "Репозиторій", ".env, *.pem, *.key та api/logs/ не відстежуються");
        } else {
            report("FAIL", "Репозиторій", `знайдено: ${forbidden.join(", ")}`);
        }

    } catch (error) {
        report("FAIL", "Репозиторій", `git ls-files: ${error.message}`);
    }
}

async function main() {
    if (IS_HTTPS) {
        await login(HTTPS_API);
        await checkApi(HTTPS_API, "/health");
        await checkApi(HTTPS_API, "/api/stations", true);
        await checkApi(HTTPS_API, "/__check_config_unknown_route__");
    } else {
        await login(API);
        await checkApi(API, "/health");
        await checkApi(API, "/api/stations", true);
        await checkApi(API, "/__check_config_unknown_route__");
    }
    await checkHttps();
    await checkTlsVersion();
    await checkCbcRejected();
    await checkDashboard("/");
    await checkDashboard("/stations");
    await checkNetwork();
    checkRepository();

    console.log(`Pass: ${passes}`);
    console.log(`Fail: ${failures}`);
    console.log(`Skip: ${skipped}`);
    console.log(`Total: ${passes + failures + skipped}`);
    console.log(`Mismatches: ${failures}`);

    process.exitCode = failures > 0 ? 1 : 0;
}

await main();
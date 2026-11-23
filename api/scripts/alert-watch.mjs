import fs from "node:fs/promises";
import path from "node:path";
import {fileURLToPath} from "node:url";

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const API_DIR = path.resolve(SCRIPT_DIR, "..");

const args = process.argv.slice(2);

const fromStart = args.includes("--from-start");
const logArg = args.find(arg => !arg.startsWith("--"));

const SECURITY_LOG = path.resolve(
    API_DIR,
    logArg || "./logs/security.jsonl"
);
const ALERTS_LOG = path.join(API_DIR, "logs", "alerts.jsonl");


const RULES = {
    brute_force_user: {
        prefixes: ["authn_login_fail:"],
        matches: event =>
            !event.event.slice("authn_login_fail:".length).startsWith("station/"),
        key: event => event.event.split(":")[1]?.split(",")[0],
        windowMs: 60_000,
        threshold: 5,
        level: "HIGH",
        response: "Перевірити обліковий запис, IP-адресу та невдалі спроби входу. За потреби тимчасово заблокувати обліковий запис."
    },

    token_reuse: {
        prefixes: ["authn_token_reuse"],
        matches: () => true,
        key: event => event.event.split(":")[1]?.split(",")[0] || event.source_ip,
        windowMs: 60_000,
        threshold: 1,
        level: "CRITICAL",
        response: "Негайно відкликати відповідну сесію та перевірити повторне використання токена. Перевірити активність облікового запису."
    },

    object_enumeration: {
        prefixes: ["authz_fail:"],
        matches: () => true,
        key: event => event.event.split(":")[1]?.split(",")[0],
        windowMs: 60_000,
        threshold: 10,
        level: "HIGH",
        response: "Перевірити спроби доступу до чужих об'єктів. За необхідності тимчасово обмежити доступ користувача."
    },

    ssrf_attempt: {
        prefixes: ["malicious_ssrf:"],
        matches: () => true,
        key: event => event.event.split(":")[1]?.split(",")[0],
        windowMs: 60_000,
        threshold: 1,
        level: "HIGH",
        response: "Перевірити спробу звернення до забороненої мережевої адреси. Перевірити джерело імпорту та мережеві обмеження."
    },

    station_anomaly: {
        prefixes: [
            "authn_login_fail:station/",
            "input_validation_fail:",
            "excess_rate_limit_exceeded:"
        ],
        matches: event => {
            if (event.event.startsWith("authn_login_fail:station/")) {
                return true;
            }

            return (
                event.event.startsWith("input_validation_fail:") ||
                event.event.startsWith("excess_rate_limit_exceeded:")
            );
        },
        key: event => {
            const args = event.event.split(":")[1] || "";

            if (args.startsWith("station/")) {
                return args.slice("station/".length).split(",")[0];
            }

            const parts = args.split(",");
            return parts[parts.length - 1];
        },
        windowMs: 60_000,
        threshold: 5,
        level: "MEDIUM",
        response: "Перевірити станцію на аномальну кількість помилок та запитів. Перевірити користувачів, які взаємодіяли зі станцією."
    },

    attack_tool: {
        prefixes: [],
        matches: event =>
            /sqlmap|nikto/i.test(event.useragent || ""),
        key: event => event.source_ip || "unknown",
        windowMs: 600_000,
        threshold: 1,
        level: "LOW",
        response: "Перевірити джерело запитів та ознаки автоматизованого сканування. Переглянути пов'язані події з цієї IP-адреси."
    }
};


const ruleState = new Map();

let offset = 0;
let pending = Buffer.alloc(0);
let polling = false;

function getRuleState(ruleName, key) {
    const id = `${ruleName}:${key}`;

    if (!ruleState.has(id)) {
        ruleState.set(id, {
            events: [],
            lastAlertAt: 0,
        });
    }

    return ruleState.get(id);
}

async function writeAlert(ruleName, rule, key, events) {
    const alert = {
        datetime: new Date().toISOString(),
        rule: ruleName,
        level: rule.level,
        key,
        count: events.length,
        first_event: events[0].datetime,
        last_event: events[events.length - 1].datetime,
        request_ids: [
            ...new Set(
                events
                    .map(event => event.request_id)
                    .filter(Boolean)
            )
        ].slice(0, 5),
        response: rule.response,
    };

    await fs.appendFile(
        ALERTS_LOG,
        JSON.stringify(alert) + "\n",
        "utf8"
    );

    console.log(
        `[ALERT] ${alert.level} ${ruleName} key=${key} count=${alert.count}`
    );
}

async function processEvent(event) {
    if (
        !event ||
        typeof event.event !== "string" ||
        typeof event.datetime !== "string"
    ) {
        return;
    }

    const eventTime = Date.parse(event.datetime);

    if (!Number.isFinite(eventTime)) return;

    const now = Date.now();

    for (const [ruleName, rule] of Object.entries(RULES)) {
        const prefixMatches = rule.prefixes.some(prefix =>
            event.event.startsWith(prefix)
        );

        if (!prefixMatches && rule.prefixes.length > 0) continue;

        if (!rule.matches(event)) continue;

        const key = rule.key(event);

        if (typeof key !== "string" || !key) continue;

        const state = getRuleState(ruleName, key);

        state.events = state.events.filter(
            item => now - item.timestamp <= rule.windowMs
        );

        state.events.push({
            timestamp: eventTime,
            datetime: event.datetime,
            request_id: event.request_id,
        });

        if (state.events.length < rule.threshold) continue;

        if (now - state.lastAlertAt < rule.windowMs) continue;

        state.lastAlertAt = now;

        await writeAlert(
            ruleName,
            rule,
            key,
            state.events
        );
    }
}

async function processLines() {
    let newline;

    while ((newline = pending.indexOf(10)) !== -1) {
        const line = pending.subarray(0, newline).toString("utf8").trim();

        pending = pending.subarray(newline + 1);

        if (!line) continue;

        try {
            const event = JSON.parse(line);
            await processEvent(event);
        } catch (error) {
            console.error("[alert-watch] Invalid log line:", error.message);
        }
    }
}

async function poll() {
    if (polling) return;
    polling = true;

    try {
        const stat = await fs.stat(SECURITY_LOG);

        if (stat.size < offset) {
            offset = 0;
            pending = Buffer.alloc(0);
        }

        if (stat.size === offset) return;

        const handle = await fs.open(SECURITY_LOG, "r");

        try {
            const length = stat.size - offset;
            const buffer = Buffer.alloc(length);

            const {bytesRead} = await handle.read(
                buffer,
                0,
                length,
                offset
            );

            offset += bytesRead;

            pending = Buffer.concat([
                pending,
                buffer.subarray(0, bytesRead),
            ]);

            await processLines();
        } finally {
            await handle.close();
        }
    } catch (error) {
        if (error.code !== "ENOENT") {
            console.error("[alert-watch] Read error:", error.message);
        }
    } finally {
        polling = false;
    }
}

async function main() {
    await fs.mkdir(path.dirname(ALERTS_LOG), {recursive: true});

    if (!fromStart) {
        try {
            const stat = await fs.stat(SECURITY_LOG);
            offset = stat.size;
        } catch (error) {
            if (error.code !== "ENOENT") throw error;
        }
    }

    console.log("[alert-watch] Started");
    console.log(`[alert-watch] Security log: ${SECURITY_LOG}`);
    console.log(`[alert-watch] Alerts log: ${ALERTS_LOG}`);
    console.log(`[alert-watch] Mode: ${fromStart ? "from-start" : "tail"}`);

    await poll();

    setInterval(poll, 1000);
}

main().catch(error => {
    console.error("[alert-watch] Fatal error:", error);
    process.exitCode = 1;
});

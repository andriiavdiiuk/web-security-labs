import {createApp} from "./app.js";
import {connectDB} from "./lib/db.js";
import {config} from "./config.js";
import {User} from "./models/index.js";
import {seedDatabase} from "./lib/seedData.js";
import http from "node:http";
import https from "node:https";
import audit, {audit_api} from "./security/audit.js";

await connectDB();

// Порожня база наповнюється автоматично. 
// Це потрібно для тимчасового MongoDB у пам'яті:
// він існує лише поки працює процес, 
// тож дані з окремого `npm run seed` до сервера не доживають.
if ((await User.countDocuments({})) === 0) {
    const n = await seedDatabase();
    console.log(`[seed] порожню базу наповнено: користувачів ${n.users}, станцій ${n.stations}`);
}

const app = createApp();

const server = config.httpsPort
    ? https.createServer(config.tlsOptions, app)
    : http.createServer(app);

const port = config.httpsPort || config.port;
const protocol = config.httpsPort ? "https" : "http";

server.listen(port, config.host, async () => {
    console.log(`[api] ${protocol}://${config.host}:${port} (DB_DRIVER=${process.env.DB_DRIVER || "mongo"})`);

    await audit({
        event: "sys_startup",
        level: "INFO",
        description: `API service started: ${protocol}://${config.host}:${port} (DB_DRIVER=${process.env.DB_DRIVER || "mongo"}) `,
    });
});

let shuttingDown = false;

async function shutdown(signal) {
    if (shuttingDown) return;
    shuttingDown = true;

    console.log(`[api] shutting down (${signal})`);

    await audit({
        event: "sys_shutdown",
        level: "INFO",
        description: "API service shutting down",
    });

    server.close(async () => {
        process.exit(0);
    });

    setTimeout(() => process.exit(1), 10000).unref();
}

process.once("SIGTERM", () => shutdown("SIGTERM"));
process.once("SIGINT", () => shutdown("SIGINT"));
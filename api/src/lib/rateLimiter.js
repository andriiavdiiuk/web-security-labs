import {rateLimit, ipKeyGenerator} from "express-rate-limit";
import {config} from "../config.js";
import {audit_api, sanitizeAuditValue} from "../security/audit.js";

function rateLimitHandler(station, limit) {
    return (req, res) => {
        void audit_api({
            event: `excess_rate_limit_exceeded:${sanitizeAuditValue(req.body?.username || station)},${limit}`,
            level: "WARN",
            description: "Request rate limit exceeded",
            status: 429,
            request: req,
        });

        res.status(429).json({
            error: "too_many_attempts",
        });
    };
}

export const loginLimiter = rateLimit({
    windowMs: config.loginRateLimits.windowMs,
    limit: config.loginRateLimits.limit,

    standardHeaders: "draft-8",
    legacyHeaders: false,

    skipSuccessfulRequests: true,

    keyGenerator: (req) => {
        const ip = ipKeyGenerator(req.ip);
        const username = String(req.body?.username || "")
            .trim()
            .toLowerCase();

        return `${ip}:${username}`;
    },

    handler: rateLimitHandler("login", config.loginRateLimits.limit)
});

export const telemetryLimiter = rateLimit({
    windowMs: config.telemetryRateLimits.windowMs,
    limit: config.telemetryRateLimits.limit,

    standardHeaders: "draft-8",
    legacyHeaders: false,

    keyGenerator: (req) => String(req.params.id),

    handler: rateLimitHandler("telemtetry", config.telemetryRateLimits.limit)
});

export const mfaLimiter = rateLimit({
    windowMs: config.mfaRateLmits.windowsMs,
    limit: config.mfaRateLmits.limit,
    standardHeaders: "draft-8",
    legacyHeaders: false,
    skipSuccessfulRequests: true,

    handler: rateLimitHandler("mfa", config.mfaRateLmits.limit)
});
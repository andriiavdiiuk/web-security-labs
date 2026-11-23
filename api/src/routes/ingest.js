import express, {Router} from "express";
import {Station, Measurement} from "../models/index.js";
import crypto from "node:crypto";
import {stationScope} from "../auth/stationScope.js";
import {sha256} from "../lib/hash.js";
import {requireAuth} from "../auth/requireAuth.js";
import {telemetryLimiter} from "../lib/rateLimiter.js";
import {TelemetrySchema} from "../validation/schemas.js";
import {requireCsrf} from "../security/requireCsrf.js";
import {audit_api, auditValidationFail, sanitizeAuditValue} from "../security/audit.js";

export const ingest = Router();
// POST /api/stations/:id/readings — приймання показників від станції моніторингу.
// Станція автентифікується заголовком X-Station-Key.
// Тіло: { pm25, pm10, no2 }
ingest.post("/:id/readings", requireCsrf, telemetryLimiter, express.json(), async (req, res) => {
    const key = req.get("x-station-key");

    const station = await Station.findOne({stationId: req.params.id});

    if (!station || !key || !station.secretHash) {
        await audit_api({
            event: `authn_login_fail:station:/${sanitizeAuditValue(req.params.id)}`,
            level: "WARN",
            description: "Invalid station key",
            status: 401,
            request: req,
        })
        return res.status(401).json({error: "invalid_station_key"});
    }

    const providedHash = sha256(key);

    if (!crypto.timingSafeEqual(
        Buffer.from(providedHash, "hex"),
        Buffer.from(station.secretHash, "hex")
    )) {
        await audit_api({
            event: `authn_login_fail:station:/${sanitizeAuditValue(req.params.id)}`,
            level: "WARN",
            description: "Invalid station key",
            status: 401,
            request: req,
        })
        return res.status(401).json({error: "invalid_station_key"});
    }


    const parsed = TelemetrySchema.safeParse(req.body);

    if (!parsed.success) {
        await auditValidationFail({
            fields: parsed.error.issues.map(
                issue => sanitizeAuditValue(issue.path.join(".")) || "request"
            ),
            subject: req.params.id,
            description: "Telemetry input validation failed",
            request: req,
        });
        return res.status(400).json({error: "invalid_reading"});
    }

    const {pm25, pm10, no2} = parsed.data;

    await Measurement.create({stationId: req.params.id, pm25, pm10, no2, ts: new Date()});
    res.status(202).json({accepted: true});
});

import {Router} from "express";
import {Station, Measurement} from "../models/index.js";
import {requireAuth, requireRole} from "../auth/requireAuth.js";
import {stationScope} from "../auth/stationScope.js";
import {GetReportsQuerySchema, GetStationsQuerySchema, PutStationsNoteSchema} from "../validation/schemas.js";
import {requireCsrf} from "../security/requireCsrf.js";
import {audit_api, auditValidationFail, sanitizeAuditValue} from "../security/audit.js";

export const stations = Router();

const stationFields = [
    "stationId",
    "name",
    "city",
    "ownerUsername",
    "latitude",
    "longitude",
    "pm25AlertThreshold",
    "note",
    "noteUpdatedBy",
];

function allowedStationQuery(scope, filter = {}) {
    return {$and: [scope, filter]};
}

function safeStationProjection() {
    return stationFields.join(" ");
}

async function handleStationNotFound(req, res) {
    const exists = await Station.exists({
        stationId: req.params.id,
    });

    if (exists) {
        await audit_api({
            event: `authz_fail:${req.dbUser.username},${sanitizeAuditValue(req.params.id)}`,
            level: "WARN",
            description: "Access to station outside permitted scope",
            status: 404,
            request: req,
        });
    }

    return res.status(404).json({error: "not_found"});
}

// Усі маршрути станцій потребують автентифікації.
stations.use(requireAuth);
stations.use(requireRole());
stations.use(stationScope);
// GET /api/stations — список станцій
stations.get("/", async (req, res) => {
    const all = await Station.find(req.stationScope)
        .select(safeStationProjection())
        .lean();

    res.json({stations: all});
});

// GET /api/stations/search?city=...&name=... — пошук станцій.
// Параметри запиту підставляються у фільтр так, як надійшли.
stations.get("/search", async (req, res) => {
    const parsed = GetStationsQuerySchema.safeParse(req.query);

    if (!parsed.success) {
        await auditValidationFail({
            fields: parsed.error.issues.map(
                issue => issue.path.join(".") || "request"
            ),
            subject: req.dbUser.username,
            description: "Station search query validation failed",
            request: req,
        });
        return res.status(400).json({error: "invalid_query"});
    }

    const filter = {};

    if (parsed.data.city) filter.city = parsed.data.city;
    if (parsed.data.name) filter.name = parsed.data.name;

    const found = await Station.find(allowedStationQuery(req.stationScope, filter))
        .select(safeStationProjection())
        .lean();

    res.json({query: req.query, stations: found});
});

// GET /api/stations/:id — одна станція
stations.get("/:id", async (req, res) => {
    const station = await Station.findOne(
        allowedStationQuery(req.stationScope, {
            stationId: sanitizeAuditValue(req.params.id),
        })
    )
        .select(safeStationProjection())
        .lean();

    if (!station) {
        return handleStationNotFound(req, res);
    }

    res.json({station});
});

// GET /api/stations/:id/measurements — вимірювання станції
stations.get("/:id/measurements", async (req, res) => {
    const station = await Station.findOne(
        allowedStationQuery(req.stationScope, {
            stationId: sanitizeAuditValue(req.params.id),
        })
    ).select("stationId").lean();

    if (!station) {
        return handleStationNotFound(req, res);
    }

    const data = await Measurement.find({
        stationId: station.stationId,
    }).lean();

    res.json({
        stationId: req.params.id,
        measurements: data,
    });
});

// PATCH /api/stations/:id/threshold  { pm25AlertThreshold } — зміна порогу тривоги PM2.5
stations.patch("/:id/threshold", requireCsrf, requireRole("admin"), async (req, res) => {
    const {pm25AlertThreshold} = req.body || {};

    if (
        typeof pm25AlertThreshold !== "number" ||
        !Number.isInteger(pm25AlertThreshold) ||
        pm25AlertThreshold < 1 ||
        pm25AlertThreshold > 500
    ) {
        await audit_api({
            event: `input_validation_fail:pm25AlertThreshold,${sanitizeAuditValue(req.params.id)}`,
            level: "INFO",
            description: "Station threshold validation failed",
            status: 400,
            request: req,
        });
        return res.sendStatus(400);
    }

    const r = await Station.updateOne(
        {stationId: req.params.id},
        {$set: {pm25AlertThreshold}}
    );

    if (!r.matchedCount) {
        return handleStationNotFound(req, res);
    }

    await audit_api({
        event: `authz_admin:${req.dbUser.username}, threshold`,
        level: "INFO",
        description: "Admin modified thresholds",
        status: 200,
        request: req,
    });
    res.json({ok: true, matched: r.matchedCount});
});

// PUT /api/stations/:id/note  { note } — текстова примітка оператора до станції.
// Значення зберігається так, як надійшло.
stations.put("/:id/note", requireCsrf, requireRole("admin", "operator"), async (req, res) => {
    const parsed = PutStationsNoteSchema.safeParse(req.body);
    if (!parsed.success) {
        await auditValidationFail({
            fields: parsed.error.issues.map(
                issue => sanitizeAuditValue(issue.path.join(".")) || ""
            ),
            subject: req.params.id,
            description: "Station note validation failed",
            request: req,
        });
        return res.status(400).json({error: "invalid_note"});
    }

    const note = parsed.data.note;

    if (typeof note !== "string" || note.length > 2000) {
        await auditValidationFail({
            fields: parsed.error.issues.map(
                issue =>sanitizeAuditValue(issue.path.join(".")) || ""
            ),
            subject: req.params.id,
            description: "Station note validation failed",
            request: req,
        });
        return res.sendStatus(400);
    }
    const r = await Station.updateOne(
        allowedStationQuery(req.stationScope, {stationId: req.params.id,}),
        {
            $set: {
                note,
                noteUpdatedBy: req.dbUser.username,
            },
        }
    );

    if (!r.matchedCount) {
        return handleStationNotFound(req, res);
    }

    res.json({ok: true});
});

// Адміністративні маршрути
export const adminStations = Router();
adminStations.use(requireAuth);
adminStations.use(requireRole("admin"));

// GET /api/admin/stations — перелік ідентифікаторів усіх станцій
adminStations.get("/", async (req, res) => {
    const all = await Station.find({});
    res.json({stations: all.map(s => s.stationId)});
});

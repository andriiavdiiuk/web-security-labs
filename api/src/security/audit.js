import path from "node:path";

const APP_ID = 'ecomonitoring.api';
const ALLOWED_LEVELS = ['INFO', 'WARN', 'ERROR', 'CRITICAL'];
import fs from "node:fs/promises";
import {config} from "../config.js";

export function sanitizeAuditValue(value, maxLength = 64) {
    if (typeof value !== "string") return null;

    return value
        .replace(/[\r\n,]/g, "_")
        .slice(0, maxLength);
}


export async function auditValidationFail({
                                              fields,
                                              subject = "",
                                              description = "Input validation failed",
                                              request,
                                          }) {
    const safeFields = [...new Set(fields)]
        .map(field => String(field).replace(/[,\r\n]/g, "_"))
        .join(",");

    const safeSubject = String(subject)
        .replace(/[,\r\n]/g, "_");

    await audit_api({
        event: `input_validation_fail:${safeFields || "request"},${safeSubject}`,
        level: "WARN",
        description,
        status: 400,
        request,
    });
}

export async function audit_api({
                                    event,
                                    level = 'INFO',
                                    description,
                                    status,
                                    request
                                }) {
    await audit({
        event, level, description,
        source_ip: request?.ip || undefined,
        useragent: request?.headers['user-agent'] || undefined,
        request_method: request?.method || undefined,
        request_uri: request?.originalUrl || undefined,
        status: status,
        request_id: request?.id || undefined
    })
}

export default async function audit({
                                        event,
                                        level = 'INFO',
                                        description,
                                        source_ip = undefined,
                                        useragent = undefined,
                                        request_method = undefined,
                                        request_uri = undefined,
                                        status = undefined,
                                        request_id = undefined,
                                    }) {
    if (!event || typeof event !== 'string') {
        throw new TypeError('Audit event must be a non-empty string');
    }

    if (!ALLOWED_LEVELS.includes(level)) {
        throw new TypeError(`Invalid audit level: ${level}`);
    }

    const record = {
        datetime: new Date().toISOString(),
        appid: APP_ID,
        event,
        level,
        description: String(description || 'Security event'),
        source_ip,
        useragent: typeof useragent === 'string'
            ? useragent.slice(0, 200)
            : undefined,
        request_method,
        request_uri: typeof request_uri === 'string'
            ? request_uri.split('?')[0]
            : undefined,
        status,
        request_id,
    };
    const file = path.resolve("logs/security.jsonl");
    try {
        await fs.mkdir(path.dirname(config.securityLog), {recursive: true});

        await fs.appendFile(
            config.securityLog,
            JSON.stringify(record) + '\n',
            'utf8'
        );
    } catch (error) {
        process.stderr.write(`Failed to write security log: ${error.message}`);
    }
}
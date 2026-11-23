import {randomUUID} from "node:crypto";
import audit, {audit_api} from "./audit.js";

export function notFoundHandler(req, res) {
    return res.status(404).json({
        error: 'not_found'
    });
}

export function payloadTooLargeHandler(err, req, res, next) {
    if (err.type === 'entity.too.large') {
        return res.status(413).json({
            error: 'payload_too_large'
        });
    }

    next(err);
}

export function badRequestHandler(err, req, res, next) {
    if (err instanceof SyntaxError && err.status === 400) {
        return res.status(400).json({
            error: 'bad_request'
        });
    }

    next(err);
}

export async function globalExceptionHandler(err, req, res, next) {
    const id = randomUUID();

   await audit({
        event: "sys_error",
        level: "ERROR",
        description: "Unhandled API exception",
    });
    return res.status(500).json({error: 'internal_error', id});
}
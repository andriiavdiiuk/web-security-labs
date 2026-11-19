import {randomUUID} from "node:crypto";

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

export function globalExceptionHandler(err, req, res, next) {
    const id = randomUUID();

    console.error(JSON.stringify({
        id,
        method: req.method,
        path: req.path,
        message: err.message,
        stack: err.stack
    }));

    return res.status(500).json({error: 'internal_error', id});
}
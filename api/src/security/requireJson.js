export default function requireJson(req, res, next)  {
    if (!['POST', 'PUT', 'PATCH'].includes(req.method)) {
        return next();
    }

    const hasBody =
        (req.headers['content-length'] && Number(req.headers['content-length']) > 0) || req.headers['transfer-encoding'];

    if (!hasBody) {
        return next();
    }

    const contentType = (req.get('Content-Type') || '')
        .split(';')[0]
        .trim()
        .toLowerCase();

    const isJson =
        contentType === 'application/json' ||
        (contentType.startsWith('application/') &&
            contentType.endsWith('+json'));

    if (!isJson) {
        return res.status(415).json({
            error: 'unsupported_media_type'
        });
    }

    next();
}
export function csrfOrigin(req, res, next) {
    if (["GET", "HEAD", "OPTIONS"].includes(req.method)) {
        return next();
    }

    const site = req.get("Sec-Fetch-Site");

    if (site && !["same-origin", "none"].includes(site)) {
        return res.status(403).json({
            error: "csrf_rejected",
        });
    }

    next();
}
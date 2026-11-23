import jwt from "jsonwebtoken";
import {verifyCsrfToken} from "./csrf.js";
import {audit_api} from "./audit.js";

export async function requireCsrf(req, res, next) {
    const accessToken = req.cookies?.accessToken;

    if (!accessToken) {
        return next();
    }

    try {
        const csrfToken = req.get("X-CSRF-Token");

        if (!verifyCsrfToken(csrfToken, req.dbUser.username)) {
            await audit_api({
                event: `malicious_csrf:${req.dbUser?.username || ""}`,
                level: "WARN",
                description: "Cross-site request rejected",
                status: 403,
                request: req,
            });

            return res.status(403).json({
                error: "csrf_rejected",
            });
        }

        return next();
    } catch {
        await audit_api({
            event: `authn_login_fail:${req.dbUser?.username || ""}`,
            level: "WARN",
            description: "Access token validation failed during CSRF check",
            status: 401,
            request: req,
        });

        return res.status(401).json({
            error: "invalid_access_token",
        });
    }
}
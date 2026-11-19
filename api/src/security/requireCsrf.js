import jwt from "jsonwebtoken";
import {verifyCsrfToken} from "./csrf.js";

export function requireCsrf(req, res, next) {
    const accessToken = req.cookies?.accessToken;

    if (!accessToken) {
        return next();
    }

    try {
        const csrfToken = req.get("X-CSRF-Token");

        if (!verifyCsrfToken(csrfToken, req.dbUser.username)) {
            return res.status(403).json({
                error: "csrf_rejected",
            });
        }

        return next();
    } catch {

        return res.status(401).json({
            error: "invalid_access_token",
        });
    }
}
import jwt from "jsonwebtoken";
import {config} from "../config.js";
import crypto from "node:crypto"

export function generateCsrfToken(sub) {
    return jwt.sign(
        {
            nonce: crypto.randomBytes(32).toString("hex"),
            purpose: "csrf",
        },
        config.csrfSecert,
        {
            algorithm: "HS256",
            subject: sub,
        }
    );
}

export function verifyCsrfToken(token, sub) {
    try {
        const payload = jwt.verify(token, config.csrfSecert, {
            algorithms: ["HS256"],
            subject: sub,
        });

        return (payload.purpose === "csrf" && typeof payload.nonce === "string");
    } catch {
        return false;
    }
}
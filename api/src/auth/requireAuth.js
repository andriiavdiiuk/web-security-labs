import {readToken} from "./tokens.js";
import {User} from "../models/index.js";
import {audit_api} from "../security/audit.js";

async function requireAuthAudit(req, username = "") {
    await audit_api({
        event: `authn_login_fail:${username}`,
        level: "WARN",
        description: "Invalid user authentication token ",
        status: 401,
        request: req,
    });
}


// Автентифікація: токен із cookie або заголовка Authorization.
export async function requireAuth(req, res, next) {
    const bearer = (req.get("authorization") || "").replace(/^Bearer /, "");
    const token = req.cookies?.accessToken || bearer;
    const payload = token ? readToken(token) : null;
    if (!payload) {
        await requireAuthAudit(req);
        return res.status(401).json({error: "unauthorized"});
    }

    const username = payload?.sub;

    if (typeof username !== "string" || !username) {
        await requireAuthAudit(req);
        return res.sendStatus(401).json({error: "unauthorized"});
    }

    const user = await User.findOne({username},
        {
            username: 1,
            role: 1,
            city: 1,
            fullName: 1,
        }
    );

    if (!user) {
        await requireAuthAudit(user.username);
        return res.sendStatus(401);
    }

    req.dbUser = user;
    req.user = payload; // { sub, role, ... }
    next();
}

// Ієрархія ролей: роль включає права перелічених ролей.
export const ROLE_INHERITS = {
    admin: ["admin", "operator", "viewer"],
    operator: ["operator", "viewer"],
    viewer: ["viewer"],
};

async function requireRoleAudit(req, username = "") {
    await audit_api({
        event: `authz_fail:${username} user role`,
        level: "WARN",
        description: "User lack required role",
        status: 403,
        request: req,
    });
}

// Перевірка ролі: requireRole("admin"), requireRole("operator", "admin") тощо.
export function requireRole(...allowed) {
    return async (req, res, next) => {
        try {
            const user = req.dbUser;

            if (!user || typeof user.role !== "string") {
                await requireRoleAudit(req);
                return res.sendStatus(403).json({error: "forbidden"});
            }

            if (!Object.hasOwn(ROLE_INHERITS, user.role)) {
                await requireRoleAudit(req, user.username);
                return res.status(403).json({
                    error: "forbidden",
                });
            }

            if (allowed.length === 0) {
                return next();
            }

            const effective = ROLE_INHERITS[user.role];
            if (effective.some(r => allowed.includes(r))) return next();
            await requireRoleAudit(req, user.username);
            return res.status(403).json({error: "forbidden"});
        } catch {
            await requireRoleAudit(req);
            return res.status(403).json({error: "forbidden"});
        }
    };
}
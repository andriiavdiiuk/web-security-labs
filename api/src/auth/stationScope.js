import {audit_api} from "../security/audit.js";

export async function stationScope(req, res, next) {
    const user = req.dbUser;

    switch (user.role) {
        case "admin":
            req.stationScope = {};
            break;

        case "operator":
            req.stationScope = {
                ownerUsername: user.username,
            };
            break;

        case "viewer":
            if (!user.city) {
                await audit_api({
                    event: `authz_fail:${user.username},station`,
                    level: "WARN",
                    description: "Viewer has no assigned city",
                    status: 403,
                    request: req,
                });

                return res.status(403).json({error: "forbidden"});
            }
            req.stationScope = {city: user.city};
            break;

        default:
            await audit_api({
                event: `authz_fail:${user.username},station`,
                level: "WARN",
                description: "Access to forbidden stattion",
                status: 403,
                request: req,
            });
            return res.status(403).json({error: "forbidden"});
    }

    return next();
}
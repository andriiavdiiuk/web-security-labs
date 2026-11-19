import {DASHBOARD_BASE} from "./api";

export function validateCsrfRequest(req: Request): boolean {
    const fetchSite = req.headers.get("Sec-Fetch-Site");

    if (fetchSite !== null) {
        return fetchSite === "same-origin";
    }

    const origin = req.headers.get("Origin");

    if (!origin) return false;

    try {
        return new URL(origin).origin === new URL(DASHBOARD_BASE).origin;
    } catch {
        return false;
    }
}
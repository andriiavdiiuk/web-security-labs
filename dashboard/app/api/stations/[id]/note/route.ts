import {cookies} from "next/headers";
import {API_BASE} from "../../../../../lib/api";
import {validateCsrfRequest} from "../../../../../lib/csrf";

// Проксі збереження примітки: переносить сесійну cookie до API.
// Реальну перевірку доступу робить API.
export async function POST(req: Request, {params}: { params: Promise<{ id: string }> }) {
    if (!validateCsrfRequest(req)) {
        return Response.json(
            {error: "csrf_rejected"},
            {status: 403}
        );
    }

    const csrfToken = req.headers.get("X-CSRF-Token");
    const {id} = await params;
    const token = (await cookies()).get("accessToken")?.value || "";
    const body = await req.text();
    const upstream = await fetch(`${API_BASE}/api/stations/${id}/note`, {
        method: "PUT",
        headers: {
            "content-type": "application/json",
            cookie: `accessToken=${token}`,
            "X-CSRF-Token": csrfToken ?? "",
        },
        body,
    });
    return new Response(await upstream.text(), {
        status: upstream.status,
        headers: {"content-type": "application/json"},
    });
}

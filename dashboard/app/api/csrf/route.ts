import {cookies} from "next/headers";
import {API_BASE} from "../../../lib/api";

export async function GET() {
    const token = (await cookies()).get("accessToken")?.value || "";

    const upstream = await fetch(`${API_BASE}/auth/csrf`, {
        headers: {
            cookie: `accessToken=${token}`,
        },
        cache: "no-store",
    });

    return new Response(await upstream.text(), {
        status: upstream.status,
        headers: {
            "Content-Type": "application/json",
            "Cache-Control": "no-store",
        },
    });
}
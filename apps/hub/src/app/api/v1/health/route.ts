import { getPool } from "@/db/client";
import { jsonError } from "@/lib/http";

export async function GET() {
  try {
    await getPool().query("SELECT 1");
    return Response.json({ ok: true, service: "secure-hub" });
  } catch (error) {
    return jsonError(error);
  }
}

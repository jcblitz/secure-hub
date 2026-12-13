import { and, eq } from "drizzle-orm";
import { getDb } from "@/db/client";
import { runArtifacts } from "@/db/schema";
import { authenticateRequest } from "@/lib/auth/api";
import { ApiError, jsonError } from "@/lib/http";

function headerFilename(name: string): string {
  return name.replace(/["\\\r\n]/g, "_");
}

export async function GET(
  req: Request,
  { params }: { params: Promise<{ id: string; artifactId: string }> },
) {
  try {
    await authenticateRequest(req, "read");
    const { id, artifactId } = await params;
    const rows = await getDb()
      .select()
      .from(runArtifacts)
      .where(and(eq(runArtifacts.id, artifactId), eq(runArtifacts.runId, id)))
      .limit(1);
    const artifact = rows[0];
    if (!artifact) throw new ApiError(404, "artifact_not_found", "Artifact not found");

    const inline = /\.(md|markdown|txt)$/i.test(artifact.filename);
    return new Response(artifact.content, {
      headers: {
        "content-type": artifact.contentType,
        "content-disposition": `${inline ? "inline" : "attachment"}; filename="${headerFilename(artifact.filename)}"; filename*=UTF-8''${encodeURIComponent(artifact.filename)}`,
        "x-content-type-options": "nosniff",
        "cache-control": "private, max-age=0, no-store",
      },
    });
  } catch (error) {
    return jsonError(error);
  }
}

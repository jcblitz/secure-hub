import { authenticateRequest } from "@/lib/auth/api";
import { getEnv } from "@/lib/env";
import { ApiError, jsonError } from "@/lib/http";
import { importTargetFiles, type UploadedFile } from "@/lib/ingest/upload";

const MAX_REQUEST_BYTES = 30 * 1024 * 1024;
const MAX_FILE_BYTES = 10 * 1024 * 1024;

export async function POST(req: Request, { params }: { params: Promise<{ slug: string }> }) {
  try {
    const actor = await authenticateRequest(req, "ingest");
    const { slug } = await params;

    const length = Number(req.headers.get("content-length") ?? "0");
    if (Number.isFinite(length) && length > MAX_REQUEST_BYTES) {
      throw new ApiError(413, "upload_too_large", "The upload exceeds the 30 MB request limit");
    }

    let form: FormData;
    try {
      form = await req.formData();
    } catch {
      throw new ApiError(400, "invalid_form", "Expected a multipart/form-data upload");
    }

    const campaignValue = form.get("campaign");
    const campaign = typeof campaignValue === "string" && campaignValue.trim() ? campaignValue.trim() : "main";
    const sourceRefValue = form.get("source_ref");
    const sourceRef =
      typeof sourceRefValue === "string" && sourceRefValue.trim() ? sourceRefValue.trim() : undefined;
    const partial = String(form.get("partial") ?? "") === "true";

    const files: UploadedFile[] = [];
    for (const entry of form.getAll("files")) {
      if (!(entry instanceof File)) continue;
      if (entry.size > MAX_FILE_BYTES) {
        throw new ApiError(413, "file_too_large", `${entry.name} exceeds the 10 MB limit`);
      }
      files.push({
        filename: entry.name,
        contentType: entry.type,
        size: entry.size,
        text: await entry.text(),
      });
    }

    const result = await importTargetFiles({ targetSlug: slug, campaign, sourceRef, partial, files }, actor);
    const base = getEnv().PUBLIC_BASE_URL.replace(/\/$/, "");
    return Response.json({ ...result, run_url: `${base}/runs/${result.runId}` }, { status: 201 });
  } catch (error) {
    return jsonError(error);
  }
}

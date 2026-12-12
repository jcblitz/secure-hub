export function withSearchParams(
  params: URLSearchParams,
  updates: Record<string, string | string[] | null | undefined>,
): string {
  const next = new URLSearchParams(params.toString());
  for (const [key, value] of Object.entries(updates)) {
    next.delete(key);
    if (Array.isArray(value)) {
      for (const entry of value) next.append(key, entry);
    } else if (value !== null && value !== undefined && value !== "") {
      next.set(key, value);
    }
  }
  const query = next.toString();
  return query ? `?${query}` : "";
}

export function searchParamsFromRecord(
  record: Record<string, string | string[] | undefined>,
): URLSearchParams {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(record)) {
    if (Array.isArray(value)) {
      for (const entry of value) params.append(key, entry);
    } else if (value !== undefined) {
      params.set(key, value);
    }
  }
  return params;
}

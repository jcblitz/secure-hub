export function truncate(value: string, max: number): string {
  const single = value.replace(/\s+/g, " ").trim();
  return single.length > max ? `${single.slice(0, max - 1)}…` : single;
}

export function printTable(headers: string[], rows: string[][], maxWidth = 48): void {
  const widths = headers.map((header, index) => {
    const cells = rows.map((row) => truncate(row[index] ?? "", maxWidth));
    return Math.max(header.length, ...cells.map((cell) => cell.length), 0);
  });
  const line = (cells: string[]) =>
    cells.map((cell, index) => truncate(cell, maxWidth).padEnd(widths[index] ?? 0)).join("  ").trimEnd();
  console.log(line(headers));
  console.log(widths.map((width) => "-".repeat(width)).join("  "));
  for (const row of rows) console.log(line(row));
}

export function printJson(value: unknown): void {
  console.log(JSON.stringify(value, null, 2));
}

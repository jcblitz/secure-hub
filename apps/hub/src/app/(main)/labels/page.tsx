import { listLabels } from "@/lib/catalog/service";
import { searchParamsFromRecord } from "@/lib/url";
import { Card, EmptyState, PageHeader, SectionTitle } from "@/components/ui";
import { DeleteLabelButton, LabelForm } from "@/components/label-form";

export const dynamic = "force-dynamic";
export const metadata = { title: "Labels" };

export default async function LabelsPage({
  searchParams,
}: {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const search = searchParamsFromRecord(await searchParams);
  const campaign = search.get("campaign") ?? "main";
  const labels = await listLabels(campaign);
  return (
    <div>
      <PageHeader
        title="Labels"
        description="Labels are many-to-many with targets. Findings inherit their target's labels for filtering."
      />
      <Card className="mb-4 p-4">
        <SectionTitle>Create label</SectionTitle>
        <div className="mt-3">
          <LabelForm />
        </div>
        <p className="mt-2 text-[11px] text-muted">
          Use <code className="rounded bg-canvas px-1">key:value</code> naming such as{" "}
          <code className="rounded bg-canvas px-1">owner:platform</code> or{" "}
          <code className="rounded bg-canvas px-1">project:payments</code>.
        </p>
      </Card>

      {labels.length ? (
        <Card className="overflow-hidden">
          <table className="w-full text-left">
            <thead>
              <tr className="border-b border-line bg-[#fafbfc] text-[11px] font-semibold uppercase tracking-wider text-faint">
                <th className="px-4 py-2.5">Label</th>
                <th className="px-4 py-2.5 text-right">Targets</th>
                <th className="px-4 py-2.5 text-right">Findings</th>
                <th className="px-4 py-2.5">Created</th>
                <th className="w-10 px-4 py-2.5" />
              </tr>
            </thead>
            <tbody>
              {labels.map((label) => (
                <tr key={label.id} className="border-b border-line last:border-0 hover:bg-[#fcfcfd]">
                  <td className="px-4 py-3 text-sm font-medium">{label.name}</td>
                  <td className="px-4 py-3 text-right text-sm tabular-nums">{label.targetCount}</td>
                  <td className="px-4 py-3 text-right text-sm tabular-nums">{label.findingCount}</td>
                  <td className="px-4 py-3 text-xs text-muted">
                    {new Date(label.createdAt).toLocaleDateString()}
                  </td>
                  <td className="px-4 py-3 text-right">
                    <DeleteLabelButton name={label.name} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      ) : (
        <EmptyState title="No labels yet" description="Create a label above and apply it to a target." />
      )}
    </div>
  );
}

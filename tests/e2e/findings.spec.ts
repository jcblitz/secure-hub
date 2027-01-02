import { expect, test } from "@playwright/test";

const email = process.env.E2E_EMAIL ?? "admin@example.com";
const password = process.env.E2E_PASSWORD ?? "change-me-now";

test.describe("secure-hub UI", () => {
  test.beforeEach(async ({ page }) => {
    await page.goto("/login");
    await page.getByLabel("Email").fill(email);
    await page.getByLabel("Password").fill(password);
    await page.getByRole("button", { name: "Sign in" }).click();
    await expect(page).toHaveURL(/\/findings/);
  });

  test("shows the priority queue and opens a vulnerability decision", async ({ page }) => {
    await expect(page.getByRole("heading", { name: "Findings" })).toBeVisible();
    await expect(page.getByRole("link", { name: "Priority queue" })).toBeVisible();
    await expect(page.getByText("Act now", { exact: true })).toBeVisible();
    const queueLink = page.locator("table tbody tr a").first();
    await expect(queueLink).toBeVisible();
    await queueLink.click();
    await expect(page).toHaveURL(/\/vulnerabilities\//);
    await expect(page.getByText("Decision", { exact: true })).toBeVisible();
    await expect(page.getByText("Rationale", { exact: true })).toBeVisible();
    await page.getByRole("link", { name: "Open primary finding" }).click();
    await expect(page.getByText("Copy remediation prompt")).toBeVisible();
  });

  test("lists all findings and opens a finding detail", async ({ page }) => {
    await expect(page.getByRole("heading", { name: "Findings" })).toBeVisible();
    await page.getByRole("link", { name: "All findings" }).click();
    await expect(page.getByText("Total findings")).toBeVisible();

    const firstFinding = page.locator("table tbody tr a").first();
    await expect(firstFinding).toBeVisible();
    await firstFinding.click();

    await expect(page.getByText("Copy remediation prompt")).toBeVisible();
    await expect(page.getByText("Copy verification prompt")).toBeVisible();
    await expect(page.getByText("Verification history")).toBeVisible();
    await expect(page.getByText("Run history")).toBeVisible();
  });

  test("opens getting started and switches to agent guidance", async ({ page }) => {
    await page.getByRole("link", { name: "Getting started" }).click();
    await expect(page).toHaveURL(/\/getting-started/);
    await expect(page.getByRole("heading", { name: /Stop drowning in findings/ })).toBeVisible();
    await page.getByRole("tab", { name: "Hand it to an agent" }).click();
    await expect(page.getByText("Agent handoff rules")).toBeVisible();
    await expect(page.getByText("secure-hub prompt <finding-id> --task verify")).toBeVisible();
  });

  test("campaign selector isolates experimental findings", async ({ page }) => {
    await page.getByLabel("Campaign").selectOption("experiment/jwt-hardening");
    await expect(page).toHaveURL(/campaign=experiment(%2F|\/)jwt-hardening/);
    await expect(
      page.getByText("Weak JWT signing key in the experimental deployment", { exact: true }),
    ).toBeVisible();
    await expect(
      page.getByText("Fastjson deserialization remote command execution"),
    ).toHaveCount(0);
  });

  test("imports security-audit output from the target screen", async ({ page }) => {
    const slug = `e2e-import-${Date.now()}`;

    await page.goto("/targets");
    await page.getByPlaceholder("slug (e.g. shop.acme.com)").fill(slug);
    await page.getByPlaceholder("Display name").fill("E2E Import Target");
    await page.getByRole("button", { name: "Add" }).click();
    await expect(page.getByRole("link", { name: slug, exact: true })).toBeVisible();

    await page.getByRole("link", { name: slug, exact: true }).click();
    await expect(page.getByRole("heading", { name: "Import findings" })).toBeVisible();

    await page.locator('input[type="file"]').setInputFiles([
      "fixtures/security-audit/six-phase.json",
      "fixtures/sarif/audit.sarif",
    ]);
    await page.getByRole("button", { name: "Import findings" }).click();
    await expect(page.getByText(/Imported six-phase\.json/)).toBeVisible({ timeout: 15_000 });

    await page.getByRole("link", { name: "View run" }).click();
    await expect(page.getByText("Uploaded artifacts")).toBeVisible();
    await expect(page.getByText("audit.sarif")).toBeVisible();
  });
});

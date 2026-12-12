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

  test("lists findings and opens a finding detail", async ({ page }) => {
    await expect(page.getByRole("heading", { name: "Findings" })).toBeVisible();
    await expect(page.getByText("Total findings")).toBeVisible();

    const firstFinding = page.locator("table tbody tr a").first();
    await expect(firstFinding).toBeVisible();
    await firstFinding.click();

    await expect(page.getByText("Copy remediation prompt")).toBeVisible();
    await expect(page.getByText("Copy verification prompt")).toBeVisible();
    await expect(page.getByText("Verification history")).toBeVisible();
    await expect(page.getByText("Run history")).toBeVisible();
  });

  test("campaign selector isolates experimental findings", async ({ page }) => {
    await page.getByLabel("Campaign").selectOption("experiment/jwt-hardening");
    await expect(page).toHaveURL(/campaign=experiment(%2F|\/)jwt-hardening/);
    await expect(
      page.getByText("Weak JWT signing key in the experimental deployment"),
    ).toBeVisible();
    await expect(
      page.getByText("Fastjson deserialization remote command execution"),
    ).toHaveCount(0);
  });
});

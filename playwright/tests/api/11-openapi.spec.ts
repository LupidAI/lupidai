import { test, expect } from '@playwright/test';
import { BASE } from '../helpers';

/**
 * OpenAPI spec and Swagger UI
 * Spec: GET /api-docs/openapi.json, GET /swagger-ui
 */

test.describe('OpenAPI & Swagger UI', () => {
  test('GET /api-docs/openapi.json returns valid OpenAPI 3.0 JSON', async ({ request }) => {
    const res = await request.get(`${BASE}/api-docs/openapi.json`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(body.openapi).toMatch(/^3\./);
    expect(body.info).toBeDefined();
    expect(body.info.title).toBeTruthy();
    expect(body.paths).toBeDefined();
  });

  test('OpenAPI spec contains required paths', async ({ request }) => {
    const res = await request.get(`${BASE}/api-docs/openapi.json`);
    const body = await res.json();
    const paths = Object.keys(body.paths ?? {});
    expect(paths.some((p) => p.includes('/agents'))).toBe(true);
    expect(paths.some((p) => p.includes('/sessions'))).toBe(true);
    expect(paths.some((p) => p.includes('/health'))).toBe(true);
  });

  test('GET /swagger-ui redirects or returns Swagger UI page', async ({ page }) => {
    const res = await page.goto(`${BASE}/swagger-ui`);
    expect([200, 301, 302]).toContain(res?.status() ?? 200);
    // Swagger UI HTML contains "swagger" or "openapi" reference
    const content = await page.content();
    const lower = content.toLowerCase();
    expect(lower.includes('swagger') || lower.includes('openapi')).toBe(true);
  });
});

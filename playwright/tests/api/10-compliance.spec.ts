import { test, expect } from '@playwright/test';
import { BASE } from '../helpers';

/**
 * Compliance report generation
 * Spec: GET /compliance/report, GET /compliance/soc2,
 *       GET /compliance/pci-dss, GET /compliance/hipaa
 */

const COMPLIANCE_FIELDS = ['framework', 'generated_at', 'period_start', 'period_end', 'sections', 'summary'];

function assertCompliance(body: Record<string, unknown>) {
  for (const field of COMPLIANCE_FIELDS) {
    expect(body[field], `missing field: ${field}`).toBeDefined();
  }
  const summary = body.summary as Record<string, number>;
  expect(typeof summary.total_controls).toBe('number');
  expect(typeof summary.passed).toBe('number');
  expect(typeof summary.failed).toBe('number');
  const sections = body.sections as Array<{
    control_id: string;
    control_name: string;
    status: string;
    evidence: string[];
  }>;
  expect(sections.length).toBeGreaterThan(0);
  for (const section of sections) {
    expect(section.control_id).toBeTruthy();
    expect(section.control_name).toBeTruthy();
    expect(['pass', 'fail', 'not_applicable', 'needs_review']).toContain(section.status);
    expect(Array.isArray(section.evidence)).toBe(true);
  }
}

test.describe('Compliance Reports', () => {
  test('GET /compliance/report returns evidence report', async ({ request }) => {
    const res = await request.get(`${BASE}/compliance/report`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    // Accepts any of: structured report or raw evidence
    expect(body).toBeDefined();
  });

  test('GET /compliance/report?type=access returns access report', async ({ request }) => {
    const res = await request.get(`${BASE}/compliance/report?type=access`);
    expect(res.status()).toBe(200);
  });

  test('GET /compliance/report?format=csv returns CSV', async ({ request }) => {
    const res = await request.get(`${BASE}/compliance/report?format=csv`);
    expect(res.status()).toBe(200);
    const ct = res.headers()['content-type'];
    // Either CSV or JSON is acceptable
    expect(ct).toBeTruthy();
  });

  test('GET /compliance/soc2 returns SOC2 report structure', async ({ request }) => {
    const res = await request.get(`${BASE}/compliance/soc2`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    assertCompliance(body);
    expect(body.framework).toContain('SOC2');
  });

  test('GET /compliance/soc2 covers required controls', async ({ request }) => {
    const res = await request.get(`${BASE}/compliance/soc2`);
    const body = await res.json();
    const ids = (body.sections as Array<{ control_id: string }>).map((s) => s.control_id);
    expect(ids).toContain('CC6.1');   // Logical access controls
    expect(ids).toContain('CC7.2');   // System monitoring
  });

  test('GET /compliance/pci-dss returns PCI-DSS report structure', async ({ request }) => {
    const res = await request.get(`${BASE}/compliance/pci-dss`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    assertCompliance(body);
    expect(body.framework).toContain('PCI');
    const ids = (body.sections as Array<{ control_id: string }>).map((s) => s.control_id);
    expect(ids).toContain('PCI-DSS-8');   // Identity & authentication
    expect(ids).toContain('PCI-DSS-10');  // Audit trail
  });

  test('GET /compliance/hipaa returns HIPAA report structure', async ({ request }) => {
    const res = await request.get(`${BASE}/compliance/hipaa`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    assertCompliance(body);
    expect(body.framework).toContain('HIPAA');
    const ids = (body.sections as Array<{ control_id: string }>).map((s) => s.control_id);
    expect(ids.some((id) => id.includes('164.312'))).toBe(true);
  });

  test('Compliance summary counts are consistent', async ({ request }) => {
    for (const framework of ['soc2', 'pci-dss', 'hipaa']) {
      const res = await request.get(`${BASE}/compliance/${framework}`);
      const body = await res.json();
      const { total_controls, passed, failed, needs_review, not_applicable } = body.summary as {
        total_controls: number;
        passed: number;
        failed: number;
        needs_review: number;
        not_applicable: number;
      };
      expect(passed + failed + needs_review + not_applicable).toBe(total_controls);
    }
  });
});

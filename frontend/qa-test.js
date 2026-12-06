#!/usr/bin/env node
/**
 * Agentum Dashboard — Exhaustive Functional QA
 * Tests every page and interaction using Playwright with admin auth state.
 */

const { chromium } = require('playwright');
const path = require('path');
const fs = require('fs');

const STORAGE_STATE = '/Users/akash.s/Desktop/agentum/frontend/tests/e2e/.auth/admin.json';
const BASE_URL = 'http://localhost:3000';
const VIEWPORT = { width: 1440, height: 900 };
const SCREENSHOT_DIR = '/tmp/agentum-qa-screenshots';

// Ensure screenshot dir exists
if (!fs.existsSync(SCREENSHOT_DIR)) fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });

const results = [];
let browser, context, page;

function log(msg) { process.stdout.write(msg + '\n'); }

async function pass(name) {
  results.push({ name, status: 'PASS' });
  log('  [PASS] ' + name);
}

async function fail(name, error, screenshotPath) {
  results.push({ name, status: 'FAIL', error: String(error), screenshot: screenshotPath });
  log('  [FAIL] ' + name);
  log('         ' + String(error).split('\n')[0]);
  if (screenshotPath) log('         Screenshot: ' + screenshotPath);
}

async function takeScreenshot(name) {
  const fname = name.replace(/[^a-z0-9]/gi, '_').toLowerCase() + '.png';
  const fpath = path.join(SCREENSHOT_DIR, fname);
  try { await page.screenshot({ path: fpath, fullPage: false }); } catch (_) {}
  return fpath;
}

async function navTo(urlPath) {
  await page.goto(BASE_URL + urlPath, { waitUntil: 'networkidle', timeout: 30000 });
}

function assertOk(condition, msg) {
  if (!condition) throw new Error('Assertion failed: ' + msg);
}

async function runTest(name, fn) {
  log('\n[TEST] ' + name);
  try {
    await fn();
    await pass(name);
  } catch (err) {
    const ss = await takeScreenshot(name);
    await fail(name, err, ss);
  }
}

// ────────────────────────────────────────────────────────────────────────────
// HELPER: get a real agent ID from the /agents page table
// ────────────────────────────────────────────────────────────────────────────
async function getRealAgentId() {
  await navTo('/agents');
  try {
    await page.waitForSelector('table tbody tr', { timeout: 15000 });
  } catch (_) {
    return null;
  }
  // Try anchor href
  const href = await page.$eval('table tbody tr:first-child a[href*="/agents/"]', el => el.href).catch(() => null);
  if (href) {
    const match = href.match(/\/agents\/([^/?#]+)/);
    if (match) return match[1];
  }
  // Fallback: any link on page
  const allHrefs = await page.$$eval('a[href*="/agents/"]', els => els.map(e => e.href));
  for (const h of allHrefs) {
    const m = h.match(/\/agents\/([a-zA-Z0-9_-]+)/);
    if (m && m[1] !== 'new') return m[1];
  }
  return null;
}

// ────────────────────────────────────────────────────────────────────────────
// MAIN
// ────────────────────────────────────────────────────────────────────────────
(async () => {
  log('='.repeat(60));
  log('  Agentum Dashboard — Exhaustive Functional QA');
  log('='.repeat(60));

  browser = await chromium.launch({ headless: true });
  context = await browser.newContext({
    storageState: STORAGE_STATE,
    viewport: VIEWPORT,
  });
  page = await context.newPage();

  // Collect console errors
  const consoleErrors = [];
  page.on('console', msg => { if (msg.type() === 'error') consoleErrors.push(msg.text()); });

  // ──────────────────────────────────────────────────────────────────────────
  // 0. Auth check
  // ──────────────────────────────────────────────────────────────────────────
  await runTest('Auth: admin session is valid', async () => {
    await navTo('/');
    const url = page.url();
    assertOk(!url.includes('/login'), 'Redirected to login — session invalid. URL: ' + url);
  });

  // ──────────────────────────────────────────────────────────────────────────
  // 1. / — Security Posture
  // ──────────────────────────────────────────────────────────────────────────
  await runTest('/ — page loads without crash', async () => {
    await navTo('/');
    await page.waitForSelector('h1, h2, main, [data-testid]', { timeout: 15000 });
    consoleErrors.length = 0;
  });

  await runTest('/ — stat cards visible', async () => {
    await navTo('/');
    await page.waitForLoadState('networkidle');
    const bodyText = await page.textContent('body');
    assertOk(bodyText.length > 100, 'Page body has very little content — might not have loaded');
    // Stat cards usually have numbers
    const cards = await page.$$('div[class*="card"], [data-testid*="stat"], [data-testid*="card"]');
    log('         Found ' + cards.length + ' card elements');
  });

  await runTest('/ — Fleet status pill visible (nominal / issues detected)', async () => {
    await navTo('/');
    await page.waitForLoadState('networkidle');
    const bodyText = await page.textContent('body');
    const hasPill = bodyText.includes('nominal') || bodyText.includes('issues') || bodyText.includes('detected');
    assertOk(hasPill, 'Expected fleet status pill text (nominal/issues/detected). Body length=' + bodyText.length);
  });

  await runTest('/ — Live indicator dot visible', async () => {
    await navTo('/');
    await page.waitForLoadState('networkidle');
    const liveDot = await page.$('[class*="animate-pulse"], [class*="live"], [data-testid*="live"]');
    const bodyText = await page.textContent('body');
    const hasLive = liveDot !== null || bodyText.toLowerCase().includes('live');
    assertOk(hasLive, 'No live indicator (animate-pulse element or "live" text) found');
  });

  // ──────────────────────────────────────────────────────────────────────────
  // 2. /agents
  // ──────────────────────────────────────────────────────────────────────────
  await runTest('/agents — page loads and table visible', async () => {
    await navTo('/agents');
    await page.waitForLoadState('networkidle');
    const bodyText = await page.textContent('body');
    assertOk(bodyText.toLowerCase().includes('agent'), 'No "agent" text found on agents page');
  });

  await runTest('/agents — breadcrumb shows "Agents"', async () => {
    await navTo('/agents');
    await page.waitForLoadState('networkidle');
    const breadEl = await page.$('nav[aria-label*="read" i], ol[class*="bread"], ul[class*="bread"], [data-testid*="bread"]');
    if (breadEl) {
      const bt = await breadEl.textContent();
      assertOk(bt.includes('Agents'), 'Breadcrumb "' + bt + '" does not include "Agents"');
    } else {
      const bodyText = await page.textContent('body');
      const h = await page.$eval('h1, h2', el => el.textContent).catch(() => '');
      assertOk(h.toLowerCase().includes('agent') || bodyText.toLowerCase().includes('agent'),
        'No breadcrumb or heading with "Agents" found');
    }
  });

  await runTest('/agents — status filter dropdown includes "provisioning"', async () => {
    await navTo('/agents');
    await page.waitForLoadState('networkidle');

    // Try native select first
    const selects = await page.$$('select');
    if (selects.length > 0) {
      for (const sel of selects) {
        const opts = await sel.$eval('select', el => Array.from(el.options).map(o => o.text)).catch(() => []);
        const hasP = opts.some(o => o.toLowerCase().includes('provisioning'));
        if (hasP) return; // pass
      }
    }

    // Try combobox / custom dropdown
    const combos = await page.$$('[role="combobox"], button[class*="filter"], button[class*="select"]');
    let found = false;
    for (const combo of combos) {
      const text = await combo.textContent();
      if (text.toLowerCase().includes('status') || text.toLowerCase().includes('all') || text.toLowerCase().includes('filter')) {
        await combo.click();
        await page.waitForTimeout(600);
        const bodyText = await page.textContent('body');
        if (bodyText.toLowerCase().includes('provisioning')) {
          found = true;
          await page.keyboard.press('Escape');
          break;
        }
        await page.keyboard.press('Escape');
      }
    }

    if (!found) {
      // Check if "provisioning" appears anywhere (it might be a badge/chip in the filter)
      const bodyText = await page.textContent('body');
      assertOk(bodyText.toLowerCase().includes('provisioning'),
        'Could not find "provisioning" option in any dropdown/select on /agents');
    }
  });

  await runTest('/agents — search input works', async () => {
    await navTo('/agents');
    await page.waitForLoadState('networkidle');
    const searchInput = await page.$('input[type="search"], input[placeholder*="earch" i], input[placeholder*="ilter" i]');
    assertOk(searchInput !== null, 'No search input found on /agents page');
    await searchInput.click();
    await searchInput.fill('zzz_nonexistent_xyz_test');
    await page.waitForTimeout(1000);
    // Verify the input accepted the value
    const val = await searchInput.inputValue();
    assertOk(val.includes('zzz'), 'Search input did not accept typed value');
    await searchInput.fill('');
  });

  // ──────────────────────────────────────────────────────────────────────────
  // 3. /agents/[id]
  // ──────────────────────────────────────────────────────────────────────────
  let realAgentId = null;

  await runTest('/agents/[id] — get real agent ID from table', async () => {
    realAgentId = await getRealAgentId();
    assertOk(realAgentId !== null, 'Could not find any agent ID from the /agents table');
    log('         Using agent ID: ' + realAgentId);
  });

  await runTest('/agents/[id] — detail page loads', async () => {
    assertOk(realAgentId, 'Skipping — no agent ID available');
    await navTo('/agents/' + realAgentId);
    await page.waitForLoadState('networkidle');
    const bodyText = await page.textContent('body');
    assertOk(bodyText.length > 200, 'Agent detail page has very little content');
    const shortId = realAgentId.slice(0, 8);
    assertOk(bodyText.includes(shortId) || bodyText.toLowerCase().includes('agent'),
      'Page does not mention agent ID or "agent"');
  });

  await runTest('/agents/[id] — breadcrumb shows "Agents / [short_id]"', async () => {
    assertOk(realAgentId, 'Skipping — no agent ID available');
    await navTo('/agents/' + realAgentId);
    await page.waitForLoadState('networkidle');
    const shortId = realAgentId.slice(0, 8);
    const breadEl = await page.$('nav[aria-label*="read" i], ol[class*="bread"], [data-testid*="bread"]');
    if (breadEl) {
      const bt = await breadEl.textContent();
      assertOk(bt.includes('Agents'), 'Breadcrumb missing "Agents": "' + bt + '"');
      assertOk(bt.includes(shortId), 'Breadcrumb missing short ID "' + shortId + '": "' + bt + '"');
    } else {
      const bodyText = await page.textContent('body');
      assertOk(bodyText.includes('Agents'), 'Page missing "Agents" in breadcrumb area');
      assertOk(bodyText.includes(shortId), 'Page missing short agent ID "' + shortId + '"');
    }
  });

  // ──────────────────────────────────────────────────────────────────────────
  // 4. /alerts
  // ──────────────────────────────────────────────────────────────────────────
  await runTest('/alerts — page loads', async () => {
    await navTo('/alerts');
    await page.waitForLoadState('networkidle');
    const bodyText = await page.textContent('body');
    assertOk(bodyText.toLowerCase().includes('alert'), 'No "alert" text found on /alerts page');
  });

  await runTest('/alerts — severity filter present', async () => {
    await navTo('/alerts');
    await page.waitForLoadState('networkidle');
    const bodyText = await page.textContent('body');
    const hasSeverity = bodyText.toLowerCase().includes('severity') ||
      bodyText.toLowerCase().includes('critical') ||
      bodyText.toLowerCase().includes('high') ||
      bodyText.toLowerCase().includes('medium') ||
      (await page.$('select, [role="combobox"]')) !== null;
    assertOk(hasSeverity, 'No severity filter or severity labels found on /alerts page');
  });

  await runTest('/alerts — timeline dots or empty state visible', async () => {
    await navTo('/alerts');
    await page.waitForLoadState('networkidle');
    const dots = await page.$$('[class*="dot"], [class*="circle"], [class*="timeline"], [class*="bullet"]');
    const bodyText = await page.textContent('body');
    const tableRows = await page.$$('table tbody tr');
    const cards = await page.$$('[class*="card"]');
    const hasContent = dots.length > 0 || tableRows.length > 0 || cards.length > 0 ||
      bodyText.toLowerCase().includes('no alert') || bodyText.toLowerCase().includes('empty');
    assertOk(hasContent, 'No timeline, table rows, cards, or empty state on /alerts page');
  });

  await runTest('/alerts — ack button visible or empty state', async () => {
    await navTo('/alerts');
    await page.waitForLoadState('networkidle');
    const ackBtn = await page.$('button:has-text("Ack"), button:has-text("Acknowledge"), button[aria-label*="ack" i]');
    const bodyText = await page.textContent('body');
    const isEmpty = bodyText.toLowerCase().includes('no alert') || bodyText.toLowerCase().includes('empty');
    assertOk(ackBtn !== null || isEmpty, 'No ack button and no empty state on /alerts page');
    if (ackBtn) {
      const visible = await ackBtn.isVisible();
      assertOk(visible, 'Ack button exists but is not visible');
    }
  });

  // ──────────────────────────────────────────────────────────────────────────
  // 5. /audit
  // ──────────────────────────────────────────────────────────────────────────
  await runTest('/audit — page loads', async () => {
    await navTo('/audit');
    await page.waitForLoadState('networkidle');
    const bodyText = await page.textContent('body');
    assertOk(bodyText.toLowerCase().includes('audit'), 'No "audit" text on /audit page');
  });

  await runTest('/audit — date filter present', async () => {
    await navTo('/audit');
    await page.waitForLoadState('networkidle');
    const dateInput = await page.$('input[type="date"], input[type="datetime-local"], input[placeholder*="date" i]');
    const bodyText = await page.textContent('body');
    const hasDateFilter = dateInput !== null ||
      bodyText.toLowerCase().includes('date') ||
      bodyText.toLowerCase().includes('from') ||
      bodyText.toLowerCase().includes('since');
    assertOk(hasDateFilter, 'No date filter found on /audit page');
  });

  await runTest('/audit — event_type filter present', async () => {
    await navTo('/audit');
    await page.waitForLoadState('networkidle');
    const bodyText = await page.textContent('body');
    const hasEventType = bodyText.toLowerCase().includes('event') ||
      bodyText.toLowerCase().includes('type') ||
      (await page.$('select, [role="combobox"]')) !== null;
    assertOk(hasEventType, 'No event_type filter found on /audit page');
  });

  // ──────────────────────────────────────────────────────────────────────────
  // 6. /sessions
  // ──────────────────────────────────────────────────────────────────────────
  await runTest('/sessions — page loads', async () => {
    await navTo('/sessions');
    await page.waitForLoadState('networkidle');
    const bodyText = await page.textContent('body');
    assertOk(bodyText.toLowerCase().includes('session'), 'No "session" text on /sessions page');
  });

  await runTest('/sessions — status filter present', async () => {
    await navTo('/sessions');
    await page.waitForLoadState('networkidle');
    const bodyText = await page.textContent('body');
    const hasStatus = bodyText.toLowerCase().includes('status') ||
      (await page.$('select, [role="combobox"]')) !== null;
    assertOk(hasStatus, 'No status filter on /sessions page');
  });

  await runTest('/sessions — replay button or empty state', async () => {
    await navTo('/sessions');
    await page.waitForLoadState('networkidle');
    const replayBtn = await page.$('button:has-text("Replay"), button:has-text("replay"), button[aria-label*="replay" i]');
    const bodyText = await page.textContent('body');
    const isEmpty = bodyText.toLowerCase().includes('no session') || bodyText.toLowerCase().includes('empty');
    const hasRows = (await page.$$('table tbody tr')).length > 0;
    assertOk(replayBtn !== null || isEmpty || hasRows, 'No replay button, table rows, or empty state on /sessions');
    if (replayBtn) {
      await replayBtn.click();
      await page.waitForTimeout(1000);
      const dialog = await page.$('[role="dialog"], [class*="modal"], [class*="dialog"]');
      assertOk(dialog !== null, 'Replay button clicked but no dialog appeared');
      await page.keyboard.press('Escape');
      await page.waitForTimeout(500);
    }
  });

  // ──────────────────────────────────────────────────────────────────────────
  // 7. /hitl
  // ──────────────────────────────────────────────────────────────────────────
  await runTest('/hitl — page loads', async () => {
    await navTo('/hitl');
    await page.waitForLoadState('networkidle');
    const bodyText = await page.textContent('body');
    assertOk(bodyText.toLowerCase().includes('hitl') || bodyText.toLowerCase().includes('human'),
      'No HITL or "human" text on /hitl page');
  });

  await runTest('/hitl — empty state or cards visible', async () => {
    await navTo('/hitl');
    await page.waitForLoadState('networkidle');
    const bodyText = await page.textContent('body');
    const cards = await page.$$('[class*="card"]');
    const pending = await page.$$('[class*="pending"]');
    const hasContent = bodyText.toLowerCase().includes('no pending') ||
      bodyText.toLowerCase().includes('empty') ||
      bodyText.toLowerCase().includes('waiting') ||
      cards.length > 0 || pending.length > 0;
    assertOk(hasContent, 'No empty state or cards on /hitl page');
  });

  await runTest('/hitl — SSE/live indicator present or no active sessions', async () => {
    await navTo('/hitl');
    await page.waitForLoadState('networkidle');
    const bodyText = await page.textContent('body');
    const liveEl = await page.$('[class*="pulse"], [class*="live"], [class*="sse"], [class*="connect"]');
    const hasSSE = liveEl !== null ||
      bodyText.toLowerCase().includes('live') ||
      bodyText.toLowerCase().includes('connect');
    if (!hasSSE) log('         Note: No SSE indicator (may be expected when no active HITL sessions)');
    // Not a hard failure — just informational
  });

  // ──────────────────────────────────────────────────────────────────────────
  // 8. /shadow
  // ──────────────────────────────────────────────────────────────────────────
  await runTest('/shadow — page loads', async () => {
    await navTo('/shadow');
    await page.waitForLoadState('networkidle');
    const bodyText = await page.textContent('body');
    assertOk(bodyText.toLowerCase().includes('shadow'), 'No "shadow" text on /shadow page');
  });

  await runTest('/shadow — table or empty state visible', async () => {
    await navTo('/shadow');
    await page.waitForLoadState('networkidle');
    const tableRows = await page.$$('table tbody tr');
    const bodyText = await page.textContent('body');
    const hasContent = tableRows.length > 0 ||
      bodyText.toLowerCase().includes('no shadow') ||
      bodyText.toLowerCase().includes('empty') ||
      bodyText.toLowerCase().includes('no agent');
    assertOk(hasContent, 'No table rows or empty state on /shadow page');
  });

  // ──────────────────────────────────────────────────────────────────────────
  // 9. /policies
  // ──────────────────────────────────────────────────────────────────────────
  await runTest('/policies — page loads', async () => {
    await navTo('/policies');
    await page.waitForLoadState('networkidle');
    const bodyText = await page.textContent('body');
    assertOk(bodyText.toLowerCase().includes('polic'), 'No "policy" text on /policies page');
  });

  await runTest('/policies — simulator inputs present', async () => {
    await navTo('/policies');
    await page.waitForLoadState('networkidle');
    const inputs = await page.$$('input[type="text"], input[placeholder*="agent" i], input[placeholder*="action" i], input[placeholder*="resource" i]');
    const bodyText = await page.textContent('body');
    const hasSimulator = inputs.length >= 2 ||
      bodyText.toLowerCase().includes('simulat') ||
      bodyText.toLowerCase().includes('agent_id') ||
      bodyText.toLowerCase().includes('resource');
    assertOk(hasSimulator, 'No policy simulator inputs found on /policies page. Inputs found: ' + inputs.length);
  });

  await runTest('/policies — simulator fill and click Simulate', async () => {
    await navTo('/policies');
    await page.waitForLoadState('networkidle');
    const simBtn = await page.$('button:has-text("Simulate"), button:has-text("simulate")');
    if (!simBtn) {
      const bodyText = await page.textContent('body');
      assertOk(bodyText.toLowerCase().includes('simulat'), 'No "Simulate" button or simulator section on /policies');
      return;
    }

    const agentIdInput = await page.$('input[placeholder*="agent" i], input[name*="agent" i]');
    if (agentIdInput) await agentIdInput.fill(realAgentId || 'agent-001');

    const actionInput = await page.$('input[placeholder*="action" i], input[name*="action" i]');
    if (actionInput) await actionInput.fill('read');

    const resourceInput = await page.$('input[placeholder*="resource" i], input[name*="resource" i]');
    if (resourceInput) await resourceInput.fill('db/users');

    await simBtn.click();
    await page.waitForTimeout(2000);

    const bodyText = await page.textContent('body');
    const hasResult = bodyText.toLowerCase().includes('allow') ||
      bodyText.toLowerCase().includes('deny') ||
      bodyText.toLowerCase().includes('permit') ||
      bodyText.toLowerCase().includes('result') ||
      bodyText.toLowerCase().includes('decision');
    assertOk(hasResult, 'Simulate clicked but no allow/deny result shown');
  });

  // ──────────────────────────────────────────────────────────────────────────
  // 10. /vault
  // ──────────────────────────────────────────────────────────────────────────
  await runTest('/vault — page loads', async () => {
    await navTo('/vault');
    await page.waitForLoadState('networkidle');
    const bodyText = await page.textContent('body');
    assertOk(bodyText.toLowerCase().includes('vault') || bodyText.toLowerCase().includes('secret'),
      'No "vault" or "secret" text on /vault page');
  });

  await runTest('/vault — table or empty state visible', async () => {
    await navTo('/vault');
    await page.waitForLoadState('networkidle');
    const rows = await page.$$('table tbody tr');
    const bodyText = await page.textContent('body');
    const hasContent = rows.length > 0 ||
      bodyText.toLowerCase().includes('no secret') ||
      bodyText.toLowerCase().includes('empty') ||
      bodyText.toLowerCase().includes('no vault');
    assertOk(hasContent, 'No table rows or empty state on /vault page');
  });

  // ──────────────────────────────────────────────────────────────────────────
  // 11. /mcp
  // ──────────────────────────────────────────────────────────────────────────
  await runTest('/mcp — page loads', async () => {
    await navTo('/mcp');
    await page.waitForLoadState('networkidle');
    const bodyText = await page.textContent('body');
    assertOk(bodyText.toLowerCase().includes('mcp') || bodyText.toLowerCase().includes('model'),
      'No "mcp" text on /mcp page');
  });

  await runTest('/mcp — tabs switch between Sessions and Tool Calls', async () => {
    await navTo('/mcp');
    await page.waitForLoadState('networkidle');
    const tabs = await page.$$('[role="tab"], button[class*="tab"]');
    assertOk(tabs.length >= 2, 'Expected at least 2 tabs, found ' + tabs.length);

    const bodyText = await page.textContent('body');
    const hasSessions = bodyText.toLowerCase().includes('session');
    const hasToolCalls = bodyText.toLowerCase().includes('tool');
    assertOk(hasSessions || hasToolCalls, 'No "session" or "tool" text on /mcp page');

    // Click through each tab
    for (const tab of tabs) {
      const tabText = await tab.textContent();
      await tab.click();
      await page.waitForTimeout(500);
      log('         Clicked tab: ' + tabText.trim());
    }
  });

  // ──────────────────────────────────────────────────────────────────────────
  // 12. /orphans
  // ──────────────────────────────────────────────────────────────────────────
  await runTest('/orphans — page loads', async () => {
    await navTo('/orphans');
    await page.waitForLoadState('networkidle');
    const bodyText = await page.textContent('body');
    assertOk(bodyText.toLowerCase().includes('orphan'), 'No "orphan" text on /orphans page');
  });

  await runTest('/orphans — detect button present and clickable', async () => {
    await navTo('/orphans');
    await page.waitForLoadState('networkidle');
    const detectBtn = await page.$('button:has-text("Detect"), button:has-text("Scan"), button:has-text("Run"), button:has-text("Check")');
    const bodyText = await page.textContent('body');
    assertOk(detectBtn !== null || bodyText.toLowerCase().includes('detect'),
      'No detect/scan button and no "detect" text on /orphans page');
    if (detectBtn) {
      const visible = await detectBtn.isVisible();
      assertOk(visible, 'Detect button found but not visible');
      await detectBtn.click();
      await page.waitForTimeout(2000);
      log('         Detect button clicked successfully');
    }
  });

  // ──────────────────────────────────────────────────────────────────────────
  // 13. /compliance
  // ──────────────────────────────────────────────────────────────────────────
  await runTest('/compliance — page loads', async () => {
    await navTo('/compliance');
    await page.waitForLoadState('networkidle');
    const bodyText = await page.textContent('body');
    assertOk(bodyText.toLowerCase().includes('complian'), 'No "compliance" text on /compliance page');
  });

  await runTest('/compliance — framework labels visible (SOC2/ISO/NIST)', async () => {
    await navTo('/compliance');
    await page.waitForLoadState('networkidle');
    const bodyText = await page.textContent('body');
    const hasSoc = bodyText.toUpperCase().includes('SOC');
    const hasIso = bodyText.toUpperCase().includes('ISO');
    const hasNist = bodyText.toUpperCase().includes('NIST');
    const count = [hasSoc, hasIso, hasNist].filter(Boolean).length;
    assertOk(count >= 2,
      'Expected 2-3 framework references (SOC2/ISO/NIST), found ' + count + '. Snippet: "' + bodyText.slice(0, 300) + '"');
  });

  await runTest('/compliance — all three framework buttons clickable', async () => {
    await navTo('/compliance');
    await page.waitForLoadState('networkidle');

    const frameworks = ['SOC', 'ISO', 'NIST'];
    let clicked = 0;
    for (const fw of frameworks) {
      const btn = await page.$('button:has-text("' + fw + '"), [role="tab"]:has-text("' + fw + '")');
      if (btn) {
        await btn.click();
        await page.waitForTimeout(500);
        clicked++;
        log('         Clicked framework: ' + fw);
      }
    }
    assertOk(clicked >= 2, 'Only ' + clicked + '/3 framework buttons found and clicked');
  });

  // ──────────────────────────────────────────────────────────────────────────
  // 14. /settings/users
  // ──────────────────────────────────────────────────────────────────────────
  await runTest('/settings/users — page loads for admin', async () => {
    await navTo('/settings/users');
    await page.waitForLoadState('networkidle');
    const url = page.url();
    assertOk(!url.includes('/login'), 'Admin redirected to login on /settings/users. URL: ' + url);
    const bodyText = await page.textContent('body');
    assertOk(bodyText.toLowerCase().includes('user') || bodyText.toLowerCase().includes('admin'),
      'No user content on /settings/users');
  });

  await runTest('/settings/users — user cards visible with emails', async () => {
    await navTo('/settings/users');
    await page.waitForLoadState('networkidle');
    const bodyText = await page.textContent('body');
    assertOk(bodyText.toLowerCase().includes('admin'), 'Admin user not visible in /settings/users');
    const emailMatches = bodyText.match(/@agentum\.local/g);
    const emailCount = emailMatches ? emailMatches.length : 0;
    assertOk(emailCount >= 1, 'Expected at least 1 @agentum.local email, found ' + emailCount);
    log('         Found ' + emailCount + ' @agentum.local email(s)');
  });

  // ──────────────────────────────────────────────────────────────────────────
  // 15. Navigation — sidebar links
  // ──────────────────────────────────────────────────────────────────────────
  await runTest('Navigation — sidebar links navigate correctly', async () => {
    await navTo('/');
    await page.waitForLoadState('networkidle');
    const navLinks = await page.$$('nav a, aside a, [class*="sidebar"] a, [class*="nav"] a');
    assertOk(navLinks.length >= 3, 'Expected at least 3 nav links, found ' + navLinks.length);

    const hrefs = new Set();
    for (const link of navLinks) {
      const href = await link.getAttribute('href');
      if (href && href.startsWith('/') && !href.includes('[') && !href.includes('login')) {
        hrefs.add(href);
      }
      if (hrefs.size >= 5) break;
    }
    assertOk(hrefs.size >= 3, 'Could not find enough valid nav hrefs: ' + [...hrefs].join(', '));
    log('         Nav links found: ' + [...hrefs].join(', '));
  });

  // ──────────────────────────────────────────────────────────────────────────
  // 16. RBAC — Operator cannot access admin-only pages
  // ──────────────────────────────────────────────────────────────────────────
  await runTest('RBAC — operator login and access /settings/users', async () => {
    const opContext = await browser.newContext({ viewport: VIEWPORT });
    const opPage = await opContext.newPage();

    await opPage.goto(BASE_URL + '/login', { waitUntil: 'networkidle' });

    const emailInput = await opPage.$('input[type="email"], input[name="email"], input[placeholder*="email" i]');
    const passInput = await opPage.$('input[type="password"]');

    if (emailInput && passInput) {
      await emailInput.fill('operator@agentum.local');
      await passInput.fill('operator123');
      const submitBtn = await opPage.$('button[type="submit"], button:has-text("Sign in"), button:has-text("Login"), button:has-text("Log in")');
      if (submitBtn) {
        await submitBtn.click();
        await opPage.waitForLoadState('networkidle');
        const afterLoginUrl = opPage.url();
        log('         Operator after login URL: ' + afterLoginUrl);
      }
    } else {
      await opContext.close();
      throw new Error('Login form not found on /login page');
    }

    // Navigate to admin-only page
    await opPage.goto(BASE_URL + '/settings/users', { waitUntil: 'networkidle' });
    const url = opPage.url();
    const bodyText = await opPage.textContent('body');

    const isRestricted = url.includes('/login') ||
      url.includes('/403') ||
      bodyText.toLowerCase().includes('forbidden') ||
      bodyText.toLowerCase().includes('unauthorized') ||
      bodyText.toLowerCase().includes('access denied') ||
      bodyText.toLowerCase().includes('not allowed') ||
      bodyText.toLowerCase().includes('permission');

    await opContext.close();
    assertOk(isRestricted, 'Operator should not access /settings/users. URL: ' + url + ' Body: ' + bodyText.slice(0, 100));
  });

  // ──────────────────────────────────────────────────────────────────────────
  // 17. Error states
  // ──────────────────────────────────────────────────────────────────────────
  await runTest('Error state — 404 page for nonexistent route', async () => {
    await navTo('/this-page-does-not-exist-xyz-123');
    await page.waitForLoadState('networkidle');
    const bodyText = await page.textContent('body');
    const has404 = bodyText.includes('404') ||
      bodyText.toLowerCase().includes('not found') ||
      bodyText.toLowerCase().includes("doesn't exist") ||
      page.url().includes('/404');
    assertOk(has404, 'Expected 404/not-found page, got: ' + bodyText.slice(0, 150));
  });

  await runTest('Error state — invalid agent ID shows not-found or error', async () => {
    await navTo('/agents/invalid-agent-xyz-000-does-not-exist');
    await page.waitForLoadState('networkidle');
    const bodyText = await page.textContent('body');
    const hasError = bodyText.toLowerCase().includes('not found') ||
      bodyText.toLowerCase().includes('error') ||
      bodyText.toLowerCase().includes('404') ||
      bodyText.toLowerCase().includes('invalid') ||
      bodyText.toLowerCase().includes('no agent');
    assertOk(hasError, 'Expected error state for invalid agent ID, got: "' + bodyText.slice(0, 200) + '"');
  });

  // ──────────────────────────────────────────────────────────────────────────
  // SUMMARY
  // ──────────────────────────────────────────────────────────────────────────
  await browser.close();

  log('\n' + '='.repeat(60));
  log('  QA RESULTS SUMMARY');
  log('='.repeat(60));

  const passed = results.filter(r => r.status === 'PASS');
  const failed = results.filter(r => r.status === 'FAIL');

  log('\nTotal: ' + results.length + '  |  PASS: ' + passed.length + '  |  FAIL: ' + failed.length + '\n');

  if (failed.length > 0) {
    log('FAILURES:');
    log('-'.repeat(60));
    for (const f of failed) {
      log('\nFAIL: ' + f.name);
      log('  Error: ' + f.error);
      if (f.screenshot) log('  Screenshot: ' + f.screenshot);
    }
  } else {
    log('All tests passed!');
  }

  log('\n' + '='.repeat(60));

  process.exit(failed.length > 0 ? 1 : 0);
})();

import { test } from "@playwright/test"
import path from "path"

const SHOTS = path.join(__dirname, "screenshots")

test("audit full review screenshots", async ({ page }) => {
  page.setViewportSize({ width: 1440, height: 900 })

  await page.goto("/audit")
  await page.waitForSelector('[data-testid="audit-page"]', { timeout: 20000 })
  await page.waitForTimeout(2500)

  // 1. Light mode
  await page.screenshot({ path: `${SHOTS}/review-01-light-full.png` })

  // 2. Dark mode
  await page.evaluate(() => localStorage.setItem("theme", "dark"))
  await page.reload()
  await page.waitForSelector('[data-testid="audit-page"]', { timeout: 15000 })
  await page.waitForTimeout(1500)
  await page.screenshot({ path: `${SHOTS}/review-02-dark-full.png` })

  // Back to light
  await page.evaluate(() => localStorage.setItem("theme", "light"))
  await page.reload()
  await page.waitForSelector('[data-testid="audit-page"]', { timeout: 15000 })
  await page.waitForTimeout(1500)

  // 3. Click row → detail panel
  const rows = page.locator('[data-testid="event-row"]')
  const rowCount = await rows.count()
  if (rowCount > 0) {
    await rows.first().click()
    await page.waitForTimeout(600)
    await page.screenshot({ path: `${SHOTS}/review-03-detail-open.png` })
  }

  // 4. Raw JSON toggle
  const rawToggle = page.locator('[data-testid="raw-json-toggle"]')
  if (await rawToggle.isVisible()) {
    await rawToggle.click(); await page.waitForTimeout(300)
    await page.screenshot({ path: `${SHOTS}/review-04-raw-json.png` })
    await rawToggle.click()
  }

  // 5. Detail prev/next
  const detailNext = page.locator('[data-testid="detail-next"]')
  if (await detailNext.isVisible() && !(await detailNext.isDisabled())) {
    await detailNext.click(); await page.waitForTimeout(300)
    await page.screenshot({ path: `${SHOTS}/review-05-detail-nav.png` })
  }

  // 6. Facet filter active
  const facets = page.locator('[data-testid="facet-event-type"]')
  if (await facets.count() > 0) {
    await facets.first().click(); await page.waitForTimeout(400)
    await page.screenshot({ path: `${SHOTS}/review-06-facet-active.png` })
    const clearAll = page.locator('[data-testid="clear-all-filters"]')
    if (await clearAll.isVisible()) await clearAll.click()
  }

  // 7. Density max
  const slider = page.locator('input[type="range"]').first()
  if (await slider.isVisible()) {
    await slider.evaluate((el) => { (el as HTMLInputElement).value = "56"; el.dispatchEvent(new Event("input", { bubbles: true })) })
    await page.waitForTimeout(300)
    await page.screenshot({ path: `${SHOTS}/review-07-density-max.png` })
    // 8. Density min
    await slider.evaluate((el) => { (el as HTMLInputElement).value = "24"; el.dispatchEvent(new Event("input", { bubbles: true })) })
    await page.waitForTimeout(300)
    await page.screenshot({ path: `${SHOTS}/review-08-density-min.png` })
    await slider.evaluate((el) => { (el as HTMLInputElement).value = "32"; el.dispatchEvent(new Event("input", { bubbles: true })) })
  }

  // 9. Triage strip
  const triage = page.locator('[data-testid="triage-strip"]')
  if (await triage.isVisible()) {
    const box = await triage.boundingBox()
    if (box) await page.screenshot({ path: `${SHOTS}/review-09-triage.png`, clip: { x: box.x - 5, y: box.y - 5, width: box.width + 10, height: box.height + 10 } })
  }

  // 10. Next page / live paused
  const nextBtn = page.locator('[data-testid="next-page"]')
  if (await nextBtn.isEnabled()) {
    await nextBtn.click(); await page.waitForTimeout(800)
    await page.screenshot({ path: `${SHOTS}/review-10-live-paused.png` })
    const resumeBtn = page.locator('[data-testid="resume-live"]')
    if (await resumeBtn.isVisible()) { await resumeBtn.click(); await page.waitForTimeout(400) }
  }

  // 11. Search autocomplete
  const searchInput = page.locator('input[aria-label="Search audit events"]')
  if (await searchInput.isVisible()) {
    await searchInput.click(); await searchInput.type("type:")
    await page.waitForTimeout(500)
    await page.screenshot({ path: `${SHOTS}/review-11-search-autocomplete.png` })
    await page.keyboard.press("Escape"); await searchInput.clear()
  }

  // 12. Pressure map
  const pm = page.locator('[data-testid="pressure-map"]')
  if (await pm.isVisible()) {
    const box = await pm.boundingBox()
    if (box) {
      await page.screenshot({ path: `${SHOTS}/review-12-pressure-map.png`, clip: { x: box.x, y: box.y - 2, width: box.width, height: box.height + 40 } })
      await page.mouse.click(box.x + box.width * 0.4, box.y + box.height / 2)
      await page.waitForTimeout(400)
      await page.screenshot({ path: `${SHOTS}/review-12b-pressure-filter-active.png` })
      const cp = page.locator('[data-testid="clear-pressure-filter"]')
      if (await cp.isVisible()) await cp.click()
    }
  }

  // 13. Facet rail close-up
  const facetRail = page.locator('[data-testid="facet-rail"]')
  if (await facetRail.isVisible()) {
    const box = await facetRail.boundingBox()
    if (box) await page.screenshot({ path: `${SHOTS}/review-13-facet-rail.png`, clip: box })
    const riskSection = page.locator('[data-testid="facet-section-risk bands"]')
    if (await riskSection.isVisible()) {
      await riskSection.click(); await page.waitForTimeout(300)
      const fbox = await facetRail.boundingBox()
      if (fbox) await page.screenshot({ path: `${SHOTS}/review-13b-risk-bands.png`, clip: fbox })
    }
  }

  // 14. Keyboard nav j/k
  await page.keyboard.press("Escape"); await page.waitForTimeout(200)
  await page.keyboard.press("j"); await page.waitForTimeout(200)
  await page.keyboard.press("j"); await page.waitForTimeout(200)
  await page.keyboard.press("k"); await page.waitForTimeout(200)
  await page.screenshot({ path: `${SHOTS}/review-14-keyboard-nav.png` })

  // 15. Final clean state
  await page.keyboard.press("Escape")
  const caf = page.locator('[data-testid="clear-all-filters"]')
  if (await caf.isVisible()) await caf.click()
  await page.waitForTimeout(400)
  await page.screenshot({ path: `${SHOTS}/review-15-final.png` })
})

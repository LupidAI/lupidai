/**
 * vitest-axe matcher type augmentation.
 *
 * `vitest-axe/matchers` is registered at runtime via `expect.extend(...)` in
 * `vitest.setup.ts` (MISSING-6). The library ships a `vitest-axe/extend-expect`
 * type augmentation, but it targets the legacy `Vi.Assertion` namespace, which
 * Vitest 4 no longer wires into `expect()`'s return type — custom matchers now
 * extend the `Matchers<T>` interface exported from the `vitest` module. Declare
 * that augmentation here so `expect(await axe(container)).toHaveNoViolations()`
 * type-checks across the a11y suites.
 */
import "vitest"

declare module "vitest" {
  interface Matchers<T = unknown> {
    toHaveNoViolations(): T
  }
  interface AsymmetricMatchersContaining {
    toHaveNoViolations(): void
  }
}

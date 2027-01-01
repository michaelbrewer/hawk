# Keenrule Example Suite

Curated multi-language, multi-framework example projects used to benchmark `keenrule` and verify framework entrypoint coverage without false positives.

## Running the Examples

From the repository root (using `keenrule` on `PATH` or `cargo run --`):

| Example | Stack | Command | Intentional Findings | Framework Entrypoints (Must NOT Flag) |
| --- | --- | --- | --- | --- |
| [`java-spring-boot`](./java-spring-boot) | Java, Spring Boot, JUnit 5, AssertJ | `keenrule check --all examples/java-spring-boot` | `KEEN006` dead helper `legacyCalculateFee`; `KEEN004` assertion-free test `smokeCallsEndpointWithoutVerifyingResult` | `@RestController`, `@GetMapping` (`getOrder`), `@Service` (`OrderService.findOrder`) |
| [`kotlin-spring-boot`](./kotlin-spring-boot) | Kotlin, Spring Boot, JUnit 5, Kotest | `keenrule check --all examples/kotlin-spring-boot` | `KEEN006` dead function `deprecatedExport` | `@Service`, `@Scheduled` (`syncActiveUsers`), Kotest `shouldBe` assertions |
| [`python-fastapi`](./python-fastapi) | Python, FastAPI, Pydantic v2, pytest | `keenrule check --all examples/python-fastapi` | `KEEN006` dead function `old_score_calc`; `KEEN005` tautological test `test_placeholder_always_passes` | `@app.get` (`health_check`), `@app.post` (`record_score`), `@field_validator` (`validate_points`) |
| [`ts-nextjs`](./ts-nextjs) | TypeScript, Next.js App Router, Vitest | `keenrule check --all examples/ts-nextjs` | `KEEN006` dead helper `unusedFormatter`; `KEEN025` warning on unvalidated `req.json() as ...` | Next.js route handlers `GET` and `POST`, Vitest `expect(...).toBe(...)` / `toEqual(...)` |
| [`postgres-terraform`](./postgres-terraform) | PostgreSQL, pgTAP, Terraform, `terraform test` | `keenrule check --all examples/postgres-terraform` | `KEEN006` dead SQL function `legacy_cleanup`; `KEEN006` unused Terraform variable `stale_cidr` | Postgres `RETURNS TRIGGER` function `set_updated_at`, live SQL function `calculate_invoice_total`, pgTAP `is(...)`, Terraform `variable "vpc_cidr"` + `run` / `assert { condition = ... }` |
| [`php-laravel`](./php-laravel) | PHP, Laravel, PHPUnit | `keenrule check --all examples/php-laravel` | `KEEN006` dead helper `legacyDiscount`; `KEEN004` assertion-free test `testOrderEndpointSmoke` | Laravel controller lifecycle methods `index` and `store`, live helper `formatAmount`, PHPUnit `$this->assertSame(...)` |
| [`ruby-rails`](./ruby-rails) | Ruby, Rails, RSpec | `keenrule check --all examples/ruby-rails` | `KEEN006` dead helper `legacy_fee_calc`; `KEEN004` assertion-free test `lists orders without verifying` | Rails controller lifecycle methods `index` and `create`, live helper `serialize_order`, RSpec `expect(...).to eq(...)` |
| [`bash-bats`](./bash-bats) | Bash, BATS (with opt-in `shellcheck` plugin config) | `keenrule check --all examples/bash-bats` | `KEEN006` dead helper `legacy_cleanup`; `KEEN004` assertion-free test `smoke run without assertion` | `main` entrypoint calling `check_env`, BATS `@test` with `assert_equal` |
| [`ci-k8s-security`](./ci-k8s-security) | GitHub Actions, GitLab CI, Dockerfile, Kubernetes | `keenrule check --all examples/ci-k8s-security` | 8× `KEEN008` findings (unpinned `@v4` action, expression injection, `curl \| bash`, secret exfil, `alpine:latest`, `chmod 777`, privileged pod, wildcard RBAC) | SHA-pinned actions, non-root `USER`, least-privilege RBAC controls |

> Note: Run with `--only require-assertions,dead-code` if the surrounding git repo has uncommitted changes and you want to isolate static checks from git-diff checks (`KEEN001`–`KEEN003`).

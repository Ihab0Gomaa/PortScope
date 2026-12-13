# PortScope Rebuild Roadmap

> Living task register for the full application-interface rebuild. Update this file in every rebuild pull request so completed work, current priority, and remaining work stay visible in the repository.

## Rebuild principles

- Rebuild the user-facing application structure and interface as a coherent product, not by stacking another theme on top of old styles.
- Keep proven import, parser, SQLite, comparison, tagging, and security-review behavior stable unless a separately tested defect requires a change.
- Preserve the project's existing upstream attribution and license obligations.
- Keep the normal Windows launch flow simple: `Start-PortScope.bat`.
- Keep new installations empty; sample XML remains optional.
- Do not introduce backup workflows, external services, AI claims, live scanning, or features outside the project scope.
- Work in small pull requests. Run the full unit and HTTP integration suite on Linux and Windows before merging.
- Do not ask for local synchronization until the full rebuild and final review are complete.

## Baseline

- Starting branch: `main`
- Starting commit: `29c59faf4e3ef08f8abf6a817928ba2deca56713`
- Existing backend boundaries: Flask blueprints, import service, repositories, parser/utilities, and SQLite.
- Existing presentation issue: multiple generations of global CSS are loaded together (`portscope.css`, `portscope-refresh.css`, `portscope-studio.css`, plus the recently added `portscope-control-room.css`). The result is layered overrides rather than one deliberate interface system.
- Existing route/page coverage: overview, scan details, compare setup, comparison results, per-port comparison, tag library, and scan log.
- Existing regression baseline: 74 tests, including a real local HTTP smoke flow and Windows compatibility coverage.

## Work phases

### Phase 0 — Repository and behavior audit
Status: **Complete**

- [x] Confirm the actual repository structure and current main commit.
- [x] Map the existing request, import, repository, parser, and template layers.
- [x] Identify the presentation debt: multiple overlapping CSS generations and a sidebar-led dashboard that still feels like a dressed-up template.
- [x] Record the behavior that must remain stable during the rebuild.

### Phase 1 — New interface foundation
Status: **Complete** · Priority: **P0**

- [x] Replace the old sidebar shell with a new application frame and navigation model.
- [x] Split the shell into small Jinja partials (header/navigation, flash messages, footer, shared page heading).
- [x] Establish one design-token and component stylesheet; remove the stacked stylesheet chain once page migration is complete.
- [x] Remove avoidable runtime CDN dependence from the application shell; keep interactions local and lightweight.
- [x] Keep active navigation, keyboard focus, landmarks, responsive behavior, and reduced-motion support.
- [x] Add regression assertions for the new shell on every primary route.

### Phase 2 — Overview and import experience
Status: **Complete** · Priority: **P1**

- [x] Build a new overview composition around saved sessions and the import action.
- [x] Present the key totals as a compact data summary, not oversized decorative cards.
- [x] Redesign the empty workspace state and optional sample-file affordance.
- [x] Improve the upload interaction and selected-file feedback without changing server-side validation.
- [x] Preserve filters, session opening, log access, and session deletion.

### Phase 3 — Scan review workspace
Status: **Complete** · Priority: **P1**

- [x] Rebuild scan summary and evidence-based security review presentation.
- [x] Rebuild host/device records and expandable port/service tables.
- [x] Make project risk heuristic limitations visible and unambiguous.
- [x] Rework host tags, service references, filters, and long script/CPE fields.
- [x] Preserve every existing detail and filter behavior.

### Phase 4 — Comparison workspace
Status: **Complete** · Priority: **P1**

- [x] Rebuild comparison selection and empty states.
- [x] Rebuild change summary, added/missing host lists, and per-host changes.
- [x] Rebuild field-level port comparison.
- [x] Keep comparison language factual (recorded differences, not proof of compromise).

### Phase 5 — Tags and logs
Status: **Complete** · Priority: **P2**

- [x] Rebuild tag inventory search, editing, and add-entry flows.
- [x] Rebuild read-only scan log presentation and missing-log notice.
- [x] Preserve accessible labels and keyboard interaction.

### Phase 6 — Cleanup and consistency
Status: **Complete** · Priority: **P2**

- [x] Remove unused legacy templates/styles/scripts and obsolete dependencies only after references are verified.
- [x] Consolidate repeated presentation patterns into shared partials/macros.
- [x] Review visual consistency, responsive overflow, empty states, and focus states across all routes.
- [x] Update README and architecture documentation to match the rebuilt presentation layer.

### Phase 7 — Final verification and local handoff
Status: **Ready for local handoff** · Priority: **P0 final gate**

- [x] Run all automated tests and the local HTTP smoke test on Linux and Windows.
- [x] Verify a fresh workspace is empty and import/sample flows still work.
- [x] Verify the Windows launcher and persistent user-data paths are unchanged.
- [x] Review merged main commit and ensure no open rebuild PRs remain.
- [ ] Apply the one final synchronization and launch on the user's Windows machine.

### Phase 8 — User visual-review corrections
Status: **Implemented and CI-verified** · Priority: **P0**

- [x] Analyze the user's actual dashboard screenshot and identify spacing, hierarchy, and readability problems.
- [x] Separate the genuine first-run state from a workspace containing previously imported sessions.
- [x] Replace the split dashboard with a single-flow overview and a dedicated first-run import panel.
- [x] Increase the small typography scale used across the interface.
- [x] Build scan-type filter options from saved session data.
- [x] Add tests for the empty first-run page, populated history view, and preserved local data across starts.
- [x] Validate the revised layout and all application routes in cross-platform CI.
- [ ] Review the local screenshot after the final synchronization.

### Phase 9 — Explicit local workspace reset
Status: **Merged and CI-verified; local reset pending** · Priority: **P0**

- [x] Explain the difference between a genuinely fresh database and persisted data from earlier use.
- [x] Add an explicit, confirmed reset action that clears all database workspace records, including global tags.
- [x] Preserve the local database file, app settings, generated secret, and original XML/log files.
- [x] Add unit tests for valid and invalid reset confirmation.
- [x] Extend the HTTP smoke flow to verify the first-run screen and empty tag library after reset.
- [x] Verify Linux and Windows CI and merge.
- [ ] Synchronize once on the user's Windows machine and run the reset action once.

## Current execution log

| Date | Change | Result |
|---|---|---|
| 2026-12-13 | Repository and behavior audit | Complete |
| 2026-12-13 | Created `rebuild/foundation-and-interface` from the audited main baseline | In progress |
| 2026-12-13 | Replaced the shared sidebar shell with reusable top-navigation partials and one local stylesheet/script | Implemented |
| 2026-12-13 | Rebuilt overview, scan detail, comparison, port detail, tag library, and log pages | Implemented |
| 2026-12-13 | Removed four superseded CSS generations and third-party shell assets | Implemented |
| 2026-12-13 | Updated local content-security policy, README, architecture notes, and route-level shell smoke assertions | Implemented |
| 2026-12-13 | CI run #280 — Linux Python 3.11 and Windows Python 3.12 | 74/74 tests passed on both platforms; HTTP smoke passed |
| 2026-12-13 | Corrected the existing comparison button-label assertion without changing the comparison flow | Complete |
| 2026-12-13 | Merged PR #32 as `e6d9f8b`; verified `main` contains the new single stylesheet and no legacy CSS files | Complete |
| 2026-12-13 | Post-merge CI run #282 — Linux and Windows | 74/74 tests passed on both platforms; HTTP smoke passed |
| 2026-12-13 | Checked repository pull-request queue after merge | No open pull requests; local Windows handoff is the only remaining step |
| 2026-12-13 | Merged PR #33 — refined overview, real first-run state, typography, and data persistence verification | Complete |
| 2026-12-13 | Merged PR #34 — distinguish unmatched filters from a genuinely empty database | Complete |
| 2026-12-13 | Post-merge CI run #288 — Linux Python 3.11 and Windows Python 3.12 | 75/75 tests passed on both platforms; HTTP smoke passed |
| 2026-12-13 | User's local screenshot findings | Existing local session #1 explains non-empty view; saved sessions are intentionally persistent and not seeded |
| 2026-12-13 | User screenshot review | Confirmed very small 7–8 px interface typography, uneven split dashboard, and one previously saved session in the local workspace |
| 2026-12-13 | User clarified that the local workspace should be completely empty once, while future imported sessions should persist normally | Selected a deliberate one-time reset instead of clearing data on every app start |
| 2026-12-13 | Added `POST /workspace/reset` and a tucked-away, confirmed **Workspace options → Clear workspace data** action | Implementation complete; CI pending |
| 2026-12-13 | Workspace reset scope | Clears scan sessions, scan results, per-session tags, upload-history rows, and global tags; preserves original XML/log files, database schema, local settings, and generated secret |
| 2026-12-13 | Merged PR #36 as `bee67c0` — explicit Workspace options reset | Complete |
| 2026-12-13 | Post-merge CI run #292 — Linux Python 3.11 and Windows Python 3.12 | 77/77 tests passed on both platforms; HTTP reset smoke passed |
| 2026-12-13 | Rebuilt the overview into first-run and populated-workspace states; raised global typography and made session-type filters data-driven | Implemented; CI pending |
| 2026-12-13 | Added regression checks for both workspace states and preservation of existing local database/import files | Implemented; CI pending |

## Definition of done

The rebuild is complete only when all primary screens share the new structure and visual language, the stacked legacy stylesheet chain is removed, the documented functions remain intact, responsive and accessibility checks are satisfactory, and both CI platforms pass. A successful homepage alone is not sufficient.

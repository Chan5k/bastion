# BASTION design system

BASTION uses the visual language of TITAN’s Monolith console for its own release protection and Java analysis workflows. The source reference is TITAN main at `5b4bf4a`. The console routes, database controls, and telemetry model stay specific to TITAN.

## Source reference

| Area           | TITAN source pattern                                                                                                | BASTION application                                                                                                                                                          |
| -------------- | ------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Color          | Graphite layers, pale blue selection and actions, green/amber/red semantics, neutral light theme                    | One palette for Protect, Sentinel, account surfaces, administration, docs, and public product pages                                                                          |
| Typography     | Variable Inter, JetBrains Mono, compact numeric readouts, medium-weight headings, tracked utility labels            | Inter for reading and actions. JetBrains Mono for identifiers, shortcut hints, counts, and logs. Marketing uses the same fonts with a larger scale                           |
| Navigation     | Grouped 206px rail, short masthead, active rows, modal command palette, compact drawer                              | Shared product shell with Workspace, Organization, and permission-gated Platform groups. Ctrl or Command + K opens route search                                              |
| Layout         | Divided metrics, restrained panel borders, distinct panel headers, inset tables                                     | Metric strips, bordered workbench panels, contained data tables, and consistent build/report surfaces                                                                        |
| Feedback       | Status text and icon cues, inline disconnected and empty states, short transitions                                  | Load and error states, form submission feedback, file progress, stage status, and reduced-motion-aware transitions                                                           |
| Responsiveness | Rail moves into an overlay at 950px, panels reflow with available content width, toolbar controls compress at 650px | App drawer below 1024px to fit the product and organization controls. Two-column content stacks on smaller screens and wide data stays inside horizontally scrollable panels |

The reference is the checked-in [theme](https://github.com/Chan5k/titan-aeternum/blob/5b4bf4a1ef61514a93887a06670e369e253b8d22/console/app/theme.css), [shell and command palette](https://github.com/Chan5k/titan-aeternum/blob/5b4bf4a1ef61514a93887a06670e369e253b8d22/console/app/page.tsx), and [overview and inspector views](https://github.com/Chan5k/titan-aeternum/blob/5b4bf4a1ef61514a93887a06670e369e253b8d22/console/app/inspect.tsx).

## Foundations

The dashboard defines its CSS variables in [design-tokens.css](../apps/dashboard/src/app/design-tokens.css). Use the semantic variable for the role. Existing Tailwind color utilities read the same variables.

| Role          | Dark      | Light     | Use                                            |
| ------------- | --------- | --------- | ---------------------------------------------- |
| `--bg`        | `#101113` | `#f3f4f6` | Work area and page canvas                      |
| `--side`      | `#151619` | `#f7f8fa` | Navigation and toolbars                        |
| `--surface`   | `#17191c` | `#ffffff` | Cards, reports, and dialogs                    |
| `--surface-2` | `#1c1e22` | `#f4f5f7` | Raised panel headers and controls              |
| `--border`    | `#33363c` | `#d3d7de` | Panel boundaries                               |
| `--fg`        | `#f2f3f5` | `#13161c` | Main copy and headings                         |
| `--muted`     | `#a5aab3` | `#505d70` | Supporting copy                                |
| `--accent`    | `#9ebcf9` | `#2855a2` | Links, focus, selection, and progress          |
| `--action`    | `#9dbcf9` | `#2756a4` | Primary button surface with `--accent-fg` text |

Use `--good`, `--warn`, and `--critical` with a descriptive label. Maintain thin dividers, 4px control corners and 6px panel corners. Controls are 36px high by default. Page padding follows the 4px spacing scale and grows at workspace widths that can support two panels. Workspace and documentation pages honor the saved theme. Corporate and product pages use the dark palette. Downloadable HTML reports carry the same palette in their inline styles so files work offline and in print.

## Components and states

- Compose authenticated pages with [WorkspaceShell](../apps/dashboard/src/components/workspace-shell.tsx). Keep navigation destinations and grouping in [navigation.ts](../apps/dashboard/src/components/navigation.ts).
- Compose workspace views with [PageHeader, Card, DataPanel, Dialog, Menu, EmptyState, and StatusBadge](../apps/dashboard/src/components/ui.tsx). Let the toolbar hold primary actions. Keep labels visible on forms, including when a placeholder is present.
- Use native dialogs for confirmation and focus containment. Send focus to the first field for data entry, restore the trigger after dismissal, and expose selection changes through native semantics or ARIA.
- Use native progress semantics with text for uploads and builds. Animate position, opacity, and chart scale using the shared 120–180 ms interaction timings and short entrance animations. Reduced motion removes entrances and progress decoration while preserving values and status text.
- Give error messages a recovery action when retrying is possible. Keep empty states specific to the current workspace, and keep tables and code scroll contained within their panels.

## Routes and workflows

| Surface                     | Routes                                                                                                                                                                 |
| --------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Marketing and account entry | Home, Protect and Sentinel product pages, sign-in, registration                                                                                                        |
| Documentation and recovery  | Documentation index and articles, 404, route error                                                                                                                     |
| Protect                     | Dashboard, projects and project detail, artifact upload, profile editor, build history and progress, outputs, security comparison, downloadable HTML report, licensing |
| Sentinel                    | Overview, projects, new scan, scan detail, billing                                                                                                                     |
| Organization and platform   | Team, settings, API keys, billing and credits, all administration views                                                                                                |

Project creation opens from the Protect dashboard or projects list and proceeds to the new project. Project detail puts artifact upload and profile configuration near the page title. Completed build data and Sentinel security evidence continue to come from the existing APIs. Layout and presentation changes require no database or migration changes.

## Verification notes

The isolated PostgreSQL QA stack reproduced an existing Sentinel overview HTTP 500 in both versions. PostgreSQL rejects the trend query at the `day` alias in [the overview endpoint](../apps/api/src/routes/sentinel.ts). The workspace shows the metrics error with a retry action and keeps recent scans available. A real compiled Java artifact completed both a Protect build and a Sentinel scan.

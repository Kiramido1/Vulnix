# Project discovery

`discover_environment(root, settings)` in `src/vulnix/ai/environment.py` produces the
`Environment`: a structured description of what is under the scan root. It is built by
filesystem inspection only. The model is not involved, and the result is the only view of the
project the model ever gets. `vulnix analyze` prints it.

## What is built

| Field of `Environment` | Meaning |
|---|---|
| `working_directory`, `root` | absolute paths (not sent to the model; only the last segment of `root` is) |
| `is_git_repository` | `<root>/.git` exists |
| `has_vulnix_config` | `vulnix.yaml` or `.vulnix.yaml` exists in the root |
| `files_considered` | number of files yielded by `ScanContext.iter_files()` after all skips |
| `components` | list of `Component` (below) |
| `skipped_directories` | `SkippedDirectory(path, reason)` entries |
| `unsupported` | `{file, reason}` for manifests of ecosystems Vulnix cannot analyse |
| `previous_scans` | up to five stored runs for this root (`run`, `command`, `findings`); filled by the workflow, empty in `vulnix analyze` |
| `notes` | limitations found during discovery |

If the root is a single file, discovery returns an empty environment with the note "The scan root
is a single file, not a project directory."

## How components are found

1. **Project-root indicators.** Every directory that holds a dependency manifest the dependency
   parsers support (`parsers.is_supported`) or a lockfile from `LOCKFILES` becomes a component.
   Lockfiles recognised: `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`,
   `pnpm-lock.yaml`, `poetry.lock`, `Pipfile.lock`, `uv.lock`, `pdm.lock`, `composer.lock`,
   `gradle.lockfile`, `Cargo.lock`, `Gemfile.lock`, `packages.lock.json`, `go.sum` (names are
   compared case-insensitively). The file name also sets `package_managers` and `ecosystems`
   (for example `package.json` → npm / npm, `requirements.txt` → pip / PyPI, `go.mod` → go
   modules / Go).
2. **Roots without a parsed manifest.** A directory that the discovery engine identified as the
   root of a frontend or backend technology also becomes a component.
3. **Nested subprojects.** Each manifest directory is its own component, so `backend/` and
   `frontend/` inside a repository are separate components, and a manifest in the repository
   root creates a component with path `.` next to them.
4. **Attaching other files to an owner.** Each remaining file of interest is attached to the
   nearest enclosing component. If no enclosing directory is a component, the owner is the
   file's top-level directory (or `.` for a file directly in the root), and a component is
   created for it.

   | Attached as | Rule |
   |---|---|
   | `infrastructure_files` | name `Dockerfile` or `Containerfile`; environment files (`.env`, `.env.*`, `*.env`); private-key file names (`id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519`); globs `dockerfile.*`, `*.dockerfile`, `containerfile.*`, `*.containerfile`, `docker-compose*.yml|yaml`, `compose*.yml|yaml`, `*.tf`, `*.tf.json`, `*.tfvars`, `*.tfvars.json`, `*.tfstate`, `*.tfstate.backup`, `*.pem`, `*.key`; or a `.yml`/`.yaml` file under a root where Kubernetes was detected whose path contains `k8s`, `kube`, `manifests` or `deploy` |
   | `server_configs` | name `nginx.conf`, `httpd.conf`, `apache2.conf`, `.htaccess`; or a `*.conf` file with a path segment `nginx`, `apache2`, `httpd`, `conf.d`, `sites-available` or `sites-enabled` |
   | `source_files` (a count) | suffix `.py`, `.js`, `.jsx`, `.mjs`, `.cjs`, `.ts`, `.tsx`, `.vue`, `.svelte`, `.php`, `.java`, `.go` |

   The rules are tried in that order; a file matches at most one. The infrastructure list
   mirrors what the `infra` module analyses by name, so that a component holding such a file is
   planned for `infrastructure_scan`.

   Because the nearest enclosing component wins, a component at `.` absorbs the files of every
   top-level directory that is not itself a component. A repository with a manifest or a `.env`
   in its root therefore shows `infra/Dockerfile` under `.`, not under a separate `infra`
   component.
5. **Technologies.** Languages and frontend/backend frameworks reported by the discovery engine
   for a root are copied to the component with the same path.
6. Components that hold nothing scannable (no manifest, lockfile, source, infrastructure file or
   server configuration) are dropped.

## Component fields

| Field | Values |
|---|---|
| `name` | directory name (the root's name for `.`) |
| `path` | relative to the scan root, `.` for the root |
| `kind` | `frontend`, `backend`, `fullstack` or `infrastructure` from `classify_roots`; otherwise `infrastructure` when the component has infrastructure files but no source and no manifests; otherwise `unknown` |
| `role` | `project`, or `test_fixture` when any segment of the path is one of `fixtures`, `__fixtures__`, `testdata`, `test-data`, `test_data`, `__snapshots__`, `corpus` |
| `languages`, `frameworks`, `ecosystems`, `package_managers` | names; a framework carries its version when one was found |
| `manifests`, `lockfiles`, `infrastructure_files`, `server_configs` | relative paths, sorted, at most 25 each |
| `source_files` | count |

`Component.evidence` derives which kinds of material a component holds: `manifests`, `source`,
`infrastructure`, `server_config`. These are the keys of `RELEVANT` in `capabilities.py` and
decide which capabilities apply (AI_ORCHESTRATION.md).

Components with role `test_fixture` are listed but not planned: the fallback planner and the
coverage check use only `Environment.projects`, and the model is told not to plan fixtures unless
the operator asks. A model plan that names a fixture component passes validation, because the
component exists inside the root.

Components are sorted with projects first, then by depth, then by path. At most
`MAX_COMPONENTS` (60) are kept; beyond that a note says how many were found.

## What is skipped, and why

Discovery uses the same file walk as every scanner (`ScanContext.iter_files`), so nothing is
described that would not also be scanned.

| Skipped | Detection | Reason shown |
|---|---|---|
| Built-in excludes | `DEFAULT_EXCLUDES` in `core/config.py` (`.git`, `node_modules`, `.venv`, `venv`, `__pycache__`, `dist`, `build`, `.next`, `.nuxt`, `vendor`, `target`, `site-packages`, `coverage`, `test-results`, `playwright-report`, tool caches, …) | from `SKIP_REASONS`: "version control data", "dependency directory", "vendor directory", "virtual environment", "generated build output", "generated artifacts"; otherwise "excluded by configuration" |
| User excludes | `--exclude` on `scan all` adds patterns. An `excludes:` list in `vulnix.yaml` replaces the built-in list instead of extending it, so repeat the built-in entries you still want. | "excluded by configuration" |
| Virtual environments under any name | the directory contains `pyvenv.cfg` | "virtual environment" |
| Directories ignored by Git | directory patterns in the root `.gitignore` (negated patterns keep a directory in scope) | "ignored by .gitignore" |
| Symbolic links | never followed, files or directories | "symbolic link (never followed)" |

Individually ignored files (for example `.env`) are not skipped; only directories are.
`--include-ignored` (or `include_ignored: true`) turns off the virtual-environment and
`.gitignore` skips. It does not turn off the built-in or user excludes. `vulnix analyze` has no
`--include-ignored` flag; use the configuration setting there.

The `skipped_directories` listing covers the top three directory levels and stops after 80
entries. Deeper skipped directories are still skipped; they are just not listed.

## Unsupported manifests

Files named in `UNSUPPORTED_MANIFESTS` are reported in `Environment.unsupported` and become
report notes ("not analysed (... is not supported)") instead of being ignored silently:
`Gemfile` without a `Gemfile.lock` beside it (same directory, exact spelling), `mix.exs`, `pubspec.yaml`, `Package.swift`,
`build.sbt`, `conanfile.txt`, `CMakeLists.txt`, `deno.json`, `bun.lockb`, `Podfile`,
`cabal.project`, `stack.yaml`.

## Notes produced

* Notes from the discovery engine itself.
* "No recognisable project was found in this directory." when there is no component.
* "`<path>`: dependency manifest without a lockfile; installed versions cannot be confirmed."
  for project components with manifests and no lockfile (not for Go or Maven).
* "`<path>`: source code without a dependency manifest; dependencies cannot be assessed."
* "`N` components found; only the first 60 are listed."

## What the model receives

`summarize_environment` in `brain.py` is the only path from the `Environment` to a prompt. It
sends names and paths, never file contents:

* `root_name` (last path segment of the root), `is_git_repository`, `files_considered`;
* per component: `path`, `kind`, `role`, `languages`, `frameworks`, `ecosystems`,
  `package_managers`, the first 8 `manifests`, `lockfiles` and `infrastructure_files`, the first
  5 `server_configs`, the `source_files` count and `contains` (the evidence kinds);
* the first 25 skipped directories with their reasons, the first 15 unsupported manifests, the
  first 10 notes and the first 3 previous scans.

The whole summary is placed under `untrusted_data` in the prompt, because file and directory
names come from the scanned project (AI_SECURITY_BOUNDARIES.md). When a prompt exceeds the
provider's token budget, the lists are cut further: 2 file names per list and component, 5
skipped directories, 3 notes (AI_DECISION_ENGINE.md, "Prompt size").

## Limitations

* A file that is not a manifest, lockfile, source file, infrastructure file or server
  configuration does not create a component and is not attached to one as scannable material.
  Such files are scanned only when they sit inside a component that is scanned for another
  reason. See AI_ORCHESTRATION.md for how this differs from the classic `vulnix scan all`.
* Only the `.gitignore` in the scan root is read, with simplified pattern handling.
* Kubernetes manifests are attached by path keywords, so manifests in a directory with another
  name are not counted as infrastructure files.
* Source files without a manifest directory above them are owned by their top-level directory,
  which can group unrelated code into one component.

## 0.6.16

### 29 Dec, 2026

CHANGES:

* Bumped to threatcl/spec v0.8.8
* Bumped other direct deps
  * hashicorp/hcl/v2 v2.26.0
  * mark3labs/mcp-go v1.10.0
  * vektah/gqlparser/v2 v2.5.67
  * yuin/goldmark v1.8.8
  * zclconf/go-cty v1.20.1

## 0.6.15

### 12 Dec, 2026

CHANGES:

* Bumped to threatcl/spec v0.8.7
* Bumped to go 1.27.5 (GO-2026-7052, GO-2026-7051, GO-2026-7049, GO-2026-7039, GO-2026-7038, GO-2026-7037)
* Bumped golang.org/x/net to v0.64.0 (GO-2026-7052, GO-2026-7051)

## 0.6.14

### 15 Nov, 2026

CHANGES:

* Tweaked the cloud validate -diff commands and cloud push with multi-segment files

## 0.6.13

### 12 Nov, 2026

CHANGES:

* Bumped to threatcl/spec v0.8.6
* Bumped to go 1.27.4
* Bumped golang.org/x/net to v0.62.0

## 0.6.12

### 8 Nov, 2026

CHANGES:

* Adjusted cloud commands HTTP client
* Bumped to threatcl/spec v0.8.5

## 0.6.11

### 22 Oct, 2026

CHANGES:

* Bumped to threatcl/spec v0.8.4
* Bumped to go 1.27.3

## 0.6.10

### 15 Oct, 2026

CHANGES:

* Bumped to threatcl/spec v0.8.3
* Bumped to go 1.27.2
* Bumped other direct deps

## 0.6.9

### 11 Sep, 2026

CHANGES:

* `cloud push` and `cloud upload` can attribute a change to its git author for
  contributor-based billing: `-git-author-email` (required if any is given),
  `-git-author-name` and `-git-commit-sha`, each defaulting to
  `THREATCL_GIT_AUTHOR_EMAIL`, `THREATCL_GIT_AUTHOR_NAME` and
  `THREATCL_GIT_COMMIT_SHA`. Attribution is only ever sent when given explicitly
  the CLI never reads it from the local git repository
* When an organization is at its plan's contributor ceiling, the API's 402
  `contributor_ceiling_reached` response is now printed as its message (which
  names the limit and the upgrade path) instead of a raw JSON dump.
  Other non-2xx responses keep the raw-body fallback.
* Bumped to Go 1.27.1
* Bumped other direct deps

## 0.6.8

### 28 Aug, 2026

CHANGES:

* Bumped to go 1.27.0
* Bumped threatcl/spec to 0.8.1

## 0.6.7

### 16 Aug, 2026

CHANGES:

* The `threatcl cloud policy` commands now speak both policy engines. A cloud
  policy is either an OPA Rego module (`-engine=rego`, the default) or a single
  threatcl `invariant` block (`-engine=invariant`), evaluated server-side by the
  same engine `threatcl validate -invariants` runs locally.
* New `threatcl cloud policy sync-invariants <file.hcl>`: imports a whole
  invariants file, one policy per `invariant` block, upserting by the block's
  name label. The import is all-or-nothing, and cloud-side metadata (enabled,
  enforced, category, tags) survives a re-run.
* `cloud policy create` and `cloud policy update` take `-file` (`-rego-file` is
  now a deprecated alias) and `-engine`. For an invariant policy the block is
  authoritative: `-name` and `-severity` default to its name label and
  `severity` attribute, and a `-severity` that contradicts the block is
  rejected locally rather than at the API.
* `cloud policy validate` takes `-engine=invariant` to validate an invariants
  file. This is organization-scoped — the server resolves the block's
  exemptions against the threat model identities your org's models declare — so
  it catches waivers a local parse cannot.
* `cloud policies` gained an ENGINE column and an `-engine` filter;
  `cloud policy` gained `-show-source` (`-show-rego` is now an alias) and shows
  the policy's engine.
* `cloud policy evaluate` and `cloud policy evaluation` now print an
  invariant's violations beneath its row — the offending item, the segment it
  came from, and the rendered message — along with any active exemptions and
  rule-evaluation errors.

## 0.6.6

### 15 Aug, 2026

CHANGES:

* The invariants engine moved out of threatcl and into the spec module, as
  `github.com/threatcl/spec/invariants`. `threatcl validate -invariants` parses
  and evaluates exactly as before — same verdicts, same output, same exit codes
  — but the CLI and Threatcl Cloud now share one parser and one evaluator, so a
  rule means the same thing wherever it runs.
* The invariants language reference now lives with the engine, in spec's
  [`docs/invariants.md`](https://github.com/threatcl/spec/blob/main/docs/invariants.md).
  threatcl's `docs/invariants.md` covers the CLI — the `-invariants` flag,
  output, exit codes, and rolling a rule out from `warning` to `error` — and
  links to the language reference.
* Bumped to `spec` 0.8.0.
* Bumped to go 1.26.6

## 0.6.5

### 1 Aug, 2026

CHANGES:

* `threatcl cloud validate -diff` now compares one segment of a multi-file
  model against that same segment in the cloud, instead of always against the
  model's default segment. The diff header names the segment it fetched
  (`cloud/<model>#<segment>`); when the segment can't be resolved the diff is
  skipped with a warning rather than run against the wrong baseline.
* Bumped to `spec` 0.7.0, which rejects duplicate threat names within a threat
  model, and duplicate control names within a threat, at parse time (after
  `expanded_control` and `control_imports` are merged in). `cloud validate` and
  `cloud push` now fail on these locally, before any network call.
* Better handling of some threatcl cloud validation errors
    * `cloud validate` runs server-side validation for every cloud-backed file
      with a `threatmodel` slug, not just segments of a multi-file model, so a
      name collision the server sees - including one produced by enriching a
      cloud `ref` from the library - is reported at validate time instead of
      first appearing at push.
    * The `parsing_error` and `duplicate_entity` error codes now render with
      guidance, and every endpoint (not just upload) decodes the API's error
      envelope rather than printing raw JSON.
    * A decoded error envelope is no longer prefixed with
      `api returned status <N>:`, which added nothing to an already readable
      message.
* Duplicate names *within* one threat model (a repeated threat, control,
  information asset, DFD element, ...) no longer carry the "must be unique when
  files are parsed together as a set" guidance, which only applies to
  threatmodel name/id collisions across files.

## 0.6.4

### Jul 29, 2026

CHANGES:

* Flags now parse anywhere in the command line for all commands
* Minor dependency bumps

## 0.6.3

### Jul 17, 2026

CHANGES:

* The `threatcl cloud` commands now allow you to set tokens against different
  API endpoints. See `threatcl cloud login -h` for more information.

## 0.6.2

### Jul 15, 2026

CHANGES:

* The `threatcl cloud` commands now handle multi-file cloud models (one model
  split across several files, keyed by each file's `threatmodel` `id`). Every
  cloud parse path (`cloud push`, `cloud upload`, `cloud create -upload`,
  `cloud validate`, `cloud validate -diff`, `cloud export`) parses a file
  *file-faithfully* — a single segment whose `extends` target lives in another
  file no longer fails client-side with "extends references unknown threat
  model id"; the server validates the assembled set and stays authoritative.
* `cloud push` and `cloud validate` gained an optional `-with=<glob>` flag: the
  target file is parsed together with the matched sibling `.hcl` files as one
  set (real file paths as input names, so relative `including`/imports
  resolve) and the same whole-set rules the server applies run locally first —
  extends resolution, name/id uniqueness, reserved id segments, one un-dotted
  root id with children beneath it, and backend-block agreement. Preflight
  failures exit non-zero before any network call.
* `cloud validate` now calls the server-side validate endpoint when the file
  declares an `id` or `extends`, and reports the server-parsed `id` and
  derived `segment`. The multi-file error codes (`child_segment_no_root`,
  `id_outside_namespace`, `set_validation_failed`, `parsing_error`) render as
  readable messages with guidance, on validate and on upload failures.
* `cloud push` refuses to create a new cloud model from a file that looks like
  a child segment (dotted `id` or `extends`) — push the root file first.
* Cloud command help now documents multi-file usage: upload the root file
  first, children after; the `threatmodel` `id` keys each file; the `backend`
  block no longer has a `segment` attribute.

## 0.6.1

### Jul 14, 2026

CHANGES:

* Bumped to `spec` `0.6.0`. The multi-file commands (`validate`, `list`, `view`,
  `dfd`, `mermaid`, `export`, `dashboard`) now parse all discovered `.hcl` files
  together as one *set* (via the new `ParseHCLRawSet`), so a `threatmodel` can
  `extends` a parent declared in a different file - previously each file was
  parsed on its own and a cross-file `extends` target failed to resolve.
* BEHAVIOR CHANGE: because those files are now parsed as one set, `threatmodel`
  names and ids must be unique across the whole set of `.hcl` files being
  processed. Previously the same name could appear in separate files and each
  was listed independently; a collision is now a parse error that names the
  offending files. `.json` threat models are still parsed individually (the
  spec set parser is HCL-only), so they keep their prior behavior.
* The `backend` block's `segment` attribute was removed in `spec` `0.6.0`;
  `segment = "..."` in a `backend` block is now a parse error.

## 0.6.0

### Jul 9, 2026

CHANGES:

* Added invariants: org-wide, machine-checked rules evaluated against threat models via `threatcl validate -invariants=<file>`. Invariants live in their own HCL file, target a collection within each model (`threat`, `control`, DFD `process`/`flow`, ...), and express conditions as native HCL expressions with `item`/`tm`/`dfd` in scope. They support `error`/`warning` severities, `when` filters, interpolated `error_message`s, and per-model exemptions with justifications. Exemptions reference models as objects — by display name (`threatmodel["Tower of London"]`) or by dotted identifier (`threatmodel.tower_of_london`, `threatmodel.buildings.tower` for nested ids, with parent models addressable at the namespace itself) — and dangling references fail loudly. See [docs/invariants.md](docs/invariants.md).
* Bumped to `spec` `0.5.2`, which introduces optional `id` and `extends` attributes on `threatmodel` blocks (namespaced identifiers and explicit inheritance), identifier-safe slug / dot-notation element references inside models, and disables remote `imports`/`including` fetches unless `allow_remote_imports = true` is set in the threatcl config. Go toolchain bumped to 1.26.5 to match.

## 0.5.2

### Jun 28, 2026

CHANGES:

* Bumped to `spec` `0.4.0`, which introduces an optional `segment` attribute to the `backend` block
* Also bumped numerous dependencies
* Re-released CI workflow

## 0.5.1

### Jun 16, 2026

CHANGES:

* Added a new `threatcl mermaid` command that outputs the raw mermaid source from `mermaid` blocks in your HCL threat models. Similar to `threatcl dfd`, it defaults to STDOUT (so it can be piped into renderers such as `mmdc`), and also supports `-out`, `-outdir`, and `-index`. It does not render images itself.

## 0.5.0

### Jun 14, 2026

CHANGES:

* Bumped threatcl to support the 0.3.1 version of the spec, this brings a number of changes
    * `threatmodel` block now includes an optional `repository` attribute (array of strings)
    * `threat` blocks now support optional `risk` blocks
* Added a new `threatcl lsp` command that runs a Language Server (LSP) over stdio, providing diagnostics, completion, hover, document symbols, and formatting for threatcl HCL threat models in LSP-capable editors. See [docs/lsp.md](docs/lsp.md) for editor wiring and current limitations.
* Built on the new `lang` language-intelligence layer in `spec`.

## 0.4.14

### Jun 7, 2026

CHANGES:

* Minor tweak to inverse the diff presented in `cloud validate -diff`

## 0.4.13

### Jun, 6, 2026

CHANGES:

* Support for `spec` 0.2.8, which brings mermaid support
* Adjusted OTM export, the graphql local server, and boilerplate to support mermaid blocks

## 0.4.12

### May 30, 2026

CHANGES:

* Bumped to `spec` 0.2.7 - now supports information_asset ref attributes
* Tidied up some of the cloud commands
* Introduced new cloud library commands associated with asset refs
* Adjusted other cloud commands to support as well
* Added `-diff` flag to `cloud validate`

## 0.4.11

### May 24, 2026

CHANGES:

* Bumped to `spec` 0.2.6
* Introduced `cloud export` command

## 0.4.10

### May 19, 2026

CHANGES:

* Minor bump to CI to release linux / arm binary

## 0.4.9

### May 16, 2026

CHANGES:

* Bumping to support `spec` 0.2.5
* New `protocol` optional attribute inside of dfd flow's
* New `dfd` cli flags to support optional rendering for flow protocols
* New `dfd` cli flags to support outputting in mermaid or d2 text formats

## 0.4.8

### May 5, 2026

CHANGES:

* Minor adjustment to dev bootstrap dependencies

## 0.4.7

### Apr 12, 2026

CHANGES:

* Adjusted default API endpoint for `threatcl cloud` commands

## 0.4.6

### Apr 10, 2026

CHANGES:

* Cloud `threatcl cloud threatmodel` command now fetches model URL

## 0.4.5

### Apr 9, 2026

CHANGES:

* Bumped a bunch of dependencies

## 0.4.4

### Mar 24, 2026

CHANGES:

* Improved auto-completion - thanks Kabir!
* Added Cloud Policy commands
* Other dependency bumps

## 0.4.3

### Feb 24, 2026

CHANGES:

* Added `cloud view -model-id` mode

## 0.4.2

### Feb 11, 2026

CHANGES:

* Added `cloud library export` and `cloud library import` commands

## 0.4.1

### Feb 8, 2026

CHANGES:

* Added API Token Env var for `cloud` commands

## 0.4.0

### Feb 7, 2026

CHANGES:

* Introduced the beta `cloud` commands

## 0.3.1

### Dec 26, 2025

CHANGES:

* Adjusted GraphQL to support unique `threat` names

## 0.3.0

### Dec 24, 2025

CHANGES:

* Bumped threatcl spec to a new minor version, 0.2.3, this brings a bunch of new features
    * You can now use `control` blocks instead of `expanded_control` blocks (this is recommended)
    * `threat` blocks now need a name, such as `threat "threat name" {`

## 0.2.8

### Nov 18, 2025

CHANGES:

* Added the `query` command to allow GraphQL queries from the Checklist

## 0.2.7

### Nov 15, 2025

CHANGES:

* Added the `server` command to expose a GraphQL API endpoint.
* Minor tweaks to the boilerplate generation too, now includes the `control_imports` examples

## 0.2.6

### Oct 14, 2025

CHANGES:

* None, version bump to fix ci/cd

## 0.2.5

### Oct 13, 2025

CHANGES:

* Minor updates to the `mcp` implementation
* We can now define more attributes of a control in a separate file and pull the reference in with `control_imports`

## 0.2.4

### May 29, 2025

CHANGES:

* New `mcp` tool added to support writing DFD PNG files

## 0.2.3
### May 26, 2025

CHANGES:

* Added `mcp` command

## 0.2.2
### Aug 16, 2024

CHANGES:

* Upgraded to threatcl/spec v0.1.10
* Added `export -format=hcl` flag

## 0.2.1
### Mar 9, 2024

CHANGES:

* Upgraded to threatcl/spec v0.1.9
* This is a minor change and doesn't actually change the spec at all

## 0.2.0
### Mar 4, 2024

CHANGES:

* Renamed hcltm to threatcl
* Moved to a new org at github

## 0.1.8
### Mar 3, 2024

CHANGES:

* Minor dependency bump

## 0.1.7
### Feb 29, 2024

CHANGES:

* Updating to Go 1.20
* Added `export` sub-command
* Added OTM support to the `export` sub-command
* Support for remote file inclusion with `go-getter`

## 0.1.6
### Mar 21, 2023

CHANGES:

* Updating to Go 1.19
* CI now builds Docker images locally in ghcr
* `hcltm` commands now support multiple DFDs per `threatmodel` block
* Spec now supports `additional_attribute` key/value blocks
* Spec now supports the legacy `data_flow_diagram` and multiple `data_flow_diagram_v2`

## 0.1.5
### Nov 13, 2022

CHANGES:

* Imports and Includes now use go-getter for accessing individual files. See https://github.com/xntrik/hcltm/issues/67
* We now have a preliminary constraints system that can be used to emit warnings (during `hcltm validate` if there are deprecated features being used
* Added `expanded_control` blocks to `threatmodel` blocks
* Added deprecation warnings for `control` strings and `proposed_control` blocks. These will be phased out eventually in favor of `expanded_control` blocks

## 0.1.4
### Nov 9, 2022

CHANGES:

* hcltm spec now allows a `threatmodel` to include another `threatmodel`. See https://github.com/xntrik/hcltm/issues/61

## 0.1.3
### Nov 5, 2022

CHANGES:

* `hcltm dashboard` now supports custom file extensions. Thanks @dvogel

## 0.1.2
### Oct 23, 2022

CHANGES:

* `hcltm terraform` now supports a number of data storing resources from Azure, GCP and AWS
* `hcltm terraform` now supports the `-tf-collection` flag for specifying other terraform resources for parsing
* Other minor changes and bug fixes

## 0.1.1
### Feb 12, 2022

CHANGES:

* Can now install with Homebrew
* Can parse Terraform output to auto generate information assets (currently just for AWS resources)
* Can output raw Graphviz DOT files of Data Flow Diagrams
* Can output SVG Data Flow Diagrams
* Changed some of the colouring of auto generated Data Flow Diagrams
* Can link Data Flow Datagram Data Stores back into the Threat Model's Information Asssets

## 0.1.0
### Oct 23, 2021

CHANGES:

* `hcltm generate interactive` now has an `editor` sub-command to open a HCL file into your editor for editing 
* Can now handle JSON input (with some caveats)
* Allow `proposed_control` blocks within a `threat` block in a `threatmodel`
* Addressed a dependabot issue - I think?
* Dashboard output can now generate HTML files
* DFDs can now have `trust_zone` blocks with other elements embedded within

## 0.0.6
### Sep 25, 2021

CHANGES:

* README now includes instructions for running with Docker, and a walk through of `hcltm generate interactive`
* `hcltm-action` is now available for GitHub Actions
* Dashboards can now have custom index and threatmodel template files
* The dashboard index filename can be changed
* The dfd command can now just spit out the first DFD PNG with a target name
* The list command now has a row for whether the threatmodel includes a dfd
* Added OWASP Proactive Controls and the AWS Security Checklist as pre-defined control HCL files

## 0.0.5
### Mar 9th, 2021

CHANGES:

* This is the same as the original upstream fork, so we're starting at version 0.0.5


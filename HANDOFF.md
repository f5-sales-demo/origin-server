# Issue 823 PHP2Shell qualification handoff

## Draft delivery

- Repository and issue `f5-sales-demo/origin-server#823`
- Draft pull request `#824` on `feature/823-azure-php2shell-fixture`
- Main incorporated at `ac2501c1229680129e3016df411c1e7c172180d4`

The draft uses the required closing reference. Issue `#823` remains open
pending a live binary qualification and independent teardown evidence.

## Implemented surfaces

- The fixture installs a pinned, resource-bounded PHP/Apache container on an
  existing VM and exposes only the dedicated route through managed nginx
  blocks. It checks the PHP session, Apache module, route, and benign response
  contracts and records deployment ownership in a mode-0600 receipt.
- The qualification script bounds private recipes and journals sanitized
  request metadata, body and query lengths, and SHA-256 digests. The evidence
  assembler uses saved telemetry and configuration readback.

## Offline evidence assembly

The fixture supports an existing VM. The qualification tool correlates saved
client, WAF, configuration, and access evidence locally.

```sh
python3 scripts/php2shell_qualification.py assemble \
  --journal "$evidence_dir/journal.json" \
  --xcsh-waf "$evidence_dir/waf.json" \
  --readback "$evidence_dir/readback.json" \
  --edge-access-log "$evidence_dir/edge.jsonl" \
  --output "$evidence_dir/evidence.json" \
  --signature 200204115
```

- The version-1 client journal carries the dedicated `owned_prefix`, a
  boolean `completed` flag, and `requests` with `request_id` and `status`.
- The xcsh JSON contains the WAF evidence object directly or in
  `details.evidence`. The object must have status `observed`, a UUID in
  `request.requestId`, and a `waf_sec_event` with an actual action and
  exactly one intended signature among its matches.
- The configuration readback carries `route` set to `/php2shell-823/`,
  boolean `deployment_verified`, `route_verified`, and `policy_verified`
  flags, and `configured_actions` keyed by signature ID. The tool derives
  the explanation and route-specific remediation from the normalized actions.
- The origin JSONL contains rows with `request_id` and integer `status`.
- The normalized edge access JSONL contains `request_id`, integer `status`,
  and boolean `upstream_forwarded` from an independent edge access record.
  Use false only when the record establishes that the edge never forwarded
  the request. A missing origin row alone cannot establish forwarding state.

Pass `--edge-access-log` to qualify a block and `--origin-access-log` to
qualify a report. Both can be supplied as separate files. `--access-log`
remains an alias for the origin log. Matching rows are preserved, including
duplicates. In saved evidence, `access_events` contains origin observations
and `edge_access_events` contains edge observations.

The tool writes a mode-0600 JSON file containing the matching rows, signature,
actions, and verification flags. It excludes source URLs, tenant and host
names, request payloads, and free-text source fields. Use a private output
directory and treat the exit status as authoritative. Malformed input can fail
before the output is replaced.

## Qualification boundary

- `Yes` requires verified deployment, route, and policy, a unique client/WAF/
  edge-access join on the same request ID, an intended signature, configured
  and observed block, matching HTTP 403, and explicit edge evidence that the
  request was never forwarded. Any matching origin row contradicts that result.
- `No` requires the same verified configuration and unique join, configured
  and observed report, a matching origin-reaching 2xx/3xx response, a
  configuration explanation, and route-specific remediation. If a matching
  edge row is supplied, it must confirm forwarding and the response status.
- Other evidence returns `failed` with a nonzero exit status.

An origin-only evidence bundle can still support `No`. A previously assembled
block bundle needs an independent edge access record to support `Yes`.

## Verification and open acceptance

Ubuntu checks cover MyPy on the four Python files, the focused and full
Python suites, Terraform formatting and validation, and Checkov. Tests
use synthetic evidence for both binary outcomes and failure cases.

Run the Python suites from the Ubuntu worktree.

```sh
uv run --with pytest pytest \
  tests/test_php2shell_fixture.py tests/test_php2shell_qualification.py -q

PYTHONPATH=tests uv run \
  --with pytest --with pyyaml --with jinja2 pytest -q
```

Azure lifecycle implementation, live evidence for the target signatures,
and independent teardown receipts remain open. The draft and disabled
auto-merge keep them as gates on issue completion.

## Private evidence retention

The existing file below remains outside the repository and must not be
committed:

`<private-evidence-root>/issue-6078/traffic-discovery-20261220.json`

- Owner: the operator for issues `xcsh#6078` and `origin-server#823`.
- Purpose: preserve the minimum prior traffic-discovery evidence needed to
  compare target-signature/API assumptions without repeating an unchanged
  request path.
- Release condition: remove it after issue `#823` has a final sanitized live
  qualification and cleanup receipt, or after the operator records that the
  evidence cannot contribute to the remaining acceptance work.

Do not copy this file into the worktree or pull request. New live receipts and
recipes need the same explicit owner, purpose, restrictive permissions, and
release condition.

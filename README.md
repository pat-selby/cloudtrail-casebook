# CloudTrail Casebook

Investigate two questions in local AWS audit logs. Did a root console sign-in explicitly report no MFA? Did the same actor complete the same policy attachment after repeated denials? Each finding includes the events that support it and a question for the analyst to check.

## Try it

Use Python 3.11 or newer and run these commands from the project directory. The project uses the Python standard library. On systems that name the interpreter differently, replace `python` with `python3` or `py -3.11`.

```sh
python -m casebook demo
python -m casebook evaluate
python -m unittest discover -s tests -v
```

The demo runs in memory. The supplied review case produces one root sign-in finding and one IAM policy retry finding. To keep a local case and inspect the evidence, run the following commands. `case.sqlite` will contain the projected evidence.

```sh
python -m casebook ingest case.sqlite examples/review.json examples/clean.json
python -m casebook findings case.sqlite
python -m casebook timeline case.sqlite IAM_POLICY_RETRY/000000000001/ac4b1e21-43a7-4d90-99d8-000000000104
```

All commands print JSON. An evaluation mismatch exits with status 1 and lists missing and unexpected evidence. Invalid input, a conflict or an unknown finding exits with status 2. A successful command exits with status 0.

### Reading the example case

In `examples/review.json`, the same principal received access denials at 09:00 and 09:09 UTC. The 09:15 event records the same `AttachRolePolicy` action against `InventoryReader` and the same `ReadOnlyAccess` policy with no error. The 09:16 success adds no second finding. The analyst can compare the 09:15 event with an approved change window before deciding how to classify it. The separate root sign-in has its own account-scoped evidence ID.

## Inputs and storage

Pass one or more local UTF-8 CloudTrail log files, each with a top-level `Records` array. A `.gz` extension selects gzip decompression. Each file has a 16 MiB decompressed size limit. CloudTrail Event History lookup responses, CloudTrail Lake tables and newline-delimited JSON need conversion to the documented envelope.

Each management record needs a 12-digit `recipientAccountId`, a hyphenated UUID `eventID`, `eventSource`, `eventName` and an `eventTime` with a date, time, and either `Z` or a numeric UTC offset. The parser accepts up to six fractional digits and stores UTC microseconds. Explicitly non-management records count as skipped. If both category flags are absent, the importer accepts the record as a legacy export. Only the listed source/action pairs can produce findings. Contradictory category flags, duplicate JSON properties and malformed required fields stop the whole import.

The database keeps selected actor, action, target, source address, result, and timestamp fields. It also keeps a SHA-256 fingerprint of each original record, calculated from sorted compact JSON with ASCII escaping. Original property ordering and file whitespace therefore do not affect replay. The timeline includes this fingerprint as `record_sha256`. Preserve the original export if an investigator needs the full record. Real identifiers, addresses and policy names can still be sensitive. Keep real exports and case databases in an appropriate private directory.

The primary key combines recipient account and event UUID. A matching fingerprint counts as a duplicate. A changed payload for the same key aborts the batch, including records already parsed from earlier files in that invocation. SQLite serializes competing importers and reports use a consistent read snapshot. A failed first import may leave an empty database file. Casebook checks an application identifier and schema version before using an existing database.

## Rules and decisions

| Finding | Required evidence | Review question |
| --- | --- | --- |
| `ROOT_CONSOLE_NO_MFA` | `signin.amazonaws.com / ConsoleLogin`, root actor account equals recipient, explicit `Success`, explicit `MFAUsed=No`, and no error | Was this expected emergency access? |
| `IAM_POLICY_RETRY` | Two or more distinct earlier authorization denials and a completed `AttachUserPolicy`, `AttachGroupPolicy` or `AttachRolePolicy` inside an inclusive 15-minute window | Which authorization or configuration change allowed the attachment, and was it approved? |

The policy rule matches recipient account, actor account, principal type, principal ID, action, target name and exact managed policy ARN. An assumed role must also match the SHA-256 fingerprint of its temporary access-key identifier. IAM users are matched at principal level, so two credentials belonging to the same IAM user can contribute. The recognized denial codes are `AccessDenied`, `AccessDeniedException` and `UnauthorizedOperation`. An error message alone prevents a completion. Repeated denials alone produce no finding.

A completed attachment clears earlier matching denials. Casebook never assumes the order of a denial and a completion with the same timestamp. Multiple completions at the same instant share one finding anchored to the lowest event UUID. File order and delivery order have no effect. Later imports recompute the evidence for the current dataset. The finding ID uses the rule, recipient and anchor UUID. Timeline lookup restricts its scan to that anchor's matching policy tuple and time window.

## Evaluation

`examples/labels.json` holds hand-written expected rules, recipient accounts and ordered event UUIDs. The detector never consults this manifest. `evaluate` imports each file into a fresh in-memory database. A finding counts as a true positive only when its rule, account and full ordered evidence match the label. An unexpected result is a false positive. A missing label match is a false negative. One incorrect evidence sequence can create both.

| Synthetic case | Records | Expected findings | What it checks |
| --- | ---: | ---: | --- |
| `review.json` | 5 | 2 | Out-of-order events, a 15-minute boundary, a later repeat and a separate root sign-in |
| `clean.json` | 20 | 0 | MFA present or unknown, failed login, mismatched actors, recipients, targets and policies, expired and single denials |
| `empty.json` | 0 | 0 | A valid empty input |

The reference evaluation yields **2 true positives, 0 false positives and 0 false negatives** across these three fictional cases. These counts measure agreement with the fixture labels. Production alert volume, precision and recall remain unmeasured. To score another labelled set, use `python -m casebook evaluate --manifest path/to/labels.json` and follow the example manifest format.

### Replay 10,000 events

```sh
python benchmark_casebook.py --events 10000
```

The benchmark generates five local exports with 10,000 fictional management events. It checks that the first import stores every event, replay adds no rows, and the single root sign-in without MFA leads back to its exact event ID. It prints counts and local timings, then removes the temporary exports and database. The results describe this synthetic workload.

## Scope and limitations

Casebook is an offline triage aid for a reviewer with authorized local management-event exports. It does not authenticate a file's origin, verify AWS digest signatures or detect omitted records. A SHA-256 fingerprint helps compare local copies of an event. A modified initial export can still produce plausible findings. Read the evidence alongside original records and change history before escalating.

Two fixed rules cover a narrow part of identity activity. Missing MFA information, missing policy targets, and unsupported identities reduce coverage. An IAM success means the corresponding CloudTrail event recorded no error. Its contents cannot establish who was operating the identity or whether a change had approval. Input size limits bound each file. A large case can still require substantial disk space and time to list all findings. The command reads local files and never uses credentials, contacts AWS, changes access or sends findings.

**Learning exercise.** Copy `review.json` and change only the 09:15 event from `09:15:00Z` to `09:15:01Z`. Import that copy into a fresh case. Predict which finding disappears and explain why the 09:16 retry cannot recover it. Restore the original file to compare the event IDs and timestamps.

## Field references

- [AWS CloudTrail record contents](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html)
- [AWS console sign-in events](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html)
- [CloudTrail userIdentity fields](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html)

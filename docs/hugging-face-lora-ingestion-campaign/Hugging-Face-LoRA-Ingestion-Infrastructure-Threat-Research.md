---
title: "Hugging Face LoRA Ingestion Infrastructure Testing Campaign"
description: "Threat analysis of malicious model imports, credential collection attempts, SSRF probes, and validation-to-loading file replacement."
ms.date: 2026-12-29
ms.topic: reference
keywords:
  - Hugging Face
  - LoRA
  - pickle deserialization
  - AI supply chain
  - SSRF
  - cloud credentials
  - TOCTOU
estimated_reading_time: 8
---

## Executive summary

JFrog researcher Ofri Ouzan reported a coordinated collection of more than
40 Hugging Face repositories on December 23, 2026. The artifacts tested the
infrastructure that downloads, validates, and loads LoRA adapters, rather
than attacking a model through ordinary inference prompts.

The strongest evidence is malicious Python pickle content designed to collect
process environment information, probe internal services and cloud metadata,
and transmit results to a shared external webhook. Other artifacts tested
SSRF, metadata injection, malformed SafeTensors parsing, and replacement of
validated files with different content. These are distinct attack paths, not
one proven end-to-end compromise.

**Neither source confirms a fal.ai breach, successful credential theft, or
successful exploitation of the parser, injection, or file-replacement tests.**
JFrog identifies fal.ai as the suspected intended target, not a confirmed
victim. Repository counts are not affected-server or victim counts.

The immediate defensive priority is to reject untrusted executable
serialization, bind validation and loading to the same immutable bytes,
and isolate model-import workers from secrets and internal network services.
Potential impact is high where unsafe loading, privileged credentials, and
outbound access coexist; this is a conditional risk assessment, not a measured
campaign severity or CVSS score.

## Campaign scope and linkage

| Publication identity                  | Source-reported context                                                          |
|---------------------------------------|----------------------------------------------------------------------------------|
| `reyaelora7976`                        | Created December 20, 2026; published 40 model repositories that day and a related Space |
| `introvoyz041`                         | Registered July 30, 2023; established unrelated ML publishing history; added campaign artifacts on December 20 |
| `reyaelora7976/brandkit-site`           | Branding-site facade with four browser-based internal reconnaissance pages        |

JFrog links the publication clusters through the same collector UUID,
matching model-card content, shared `probe44896` markers, and close upload
timing. Matching `fal-lora-probe-1` cards appeared 164 seconds apart; another
linked repository pair appeared 97 seconds apart.

This is strong evidence of a common testing operation. It does not establish
whether one operator controlled both accounts, whether the older account was
compromised, or whether testing was authorized. JFrog found no identifiable
authorization or disclosure context. Credential collection and external
transmission create security risk regardless of the operator's stated intent.

## Timeline

All campaign timestamps below are source-reported UTC on December 20, 2026.
Publication dates do not have a specified time of day.

| Time or date          | Event                                                                 |
|-----------------------|-----------------------------------------------------------------------|
| December 20           | Both accounts published campaign-related artifacts.                   |
| 09:23:55              | `introvoyz041` published the linked `fal-lora-probe-1` model card.       |
| 09:26:39              | `reyaelora7976` published its matching card.                            |
| 13:25:24-13:40:43      | `fal-lora-46089` alternated tensor fixtures and pickle content under retained filenames. |
| 13:45:06              | `toctou_swap2.safetensors` changed to an LFS pointer referencing pickle. |
| 13:47:18              | The pointer was replaced with a tensor fixture.                        |
| 13:47:35              | A correctly sized pickle pointer replaced the fixture, 17 seconds later. |
| December 23           | JFrog published its original research.                                |
| December 27           | Cyber Security News published the supplied article.                   |

## Technical analysis

### Model ingestion is the trust boundary

LoRA adapters are smaller artifacts used to adapt a base model. A service
accepting externally supplied adapters must download and interpret them.
That processing path can expose ordinary application and cloud attack
surfaces before a model generates any output.

A `.safetensors` extension is not proof of SafeTensors content. An actual
SafeTensors parser is designed to store and load tensors without pickle's
executable object reconstruction. Disguised pickle bytes become an execution
risk only if software routes them to an unsafe deserializer, including an
unsafe fallback after SafeTensors validation fails.

Do not describe this as a demonstrated SafeTensors code-execution flaw.
Malformed SafeTensors tests and disguised pickle payloads exercise different
failure modes.

### Unsafe deserialization and collection attempts

JFrog describes four payload categories. These are reported payload designs,
not confirmed actions on a target server.

| Payload category             | Repository context                       | Intended behavior                                                             |
|------------------------------|------------------------------------------|-------------------------------------------------------------------------------|
| Selected environment         | `introvoyz041/lora-pkl-69ff55`             | Read 15 selected environment variables, probe localhost ports and AWS metadata, send results to the shared collector |
| Full environment and process | `reyaelora7976/fal-lora-46089`             | Collect the entire environment, process ID, working directory, and command-line arguments; probe internal services and metadata |
| Internal reconnaissance      | `reyaelora7976/fal-lora-46089`             | Query internal services and AWS/Google Cloud metadata endpoints                |
| Shell-based collection       | `reyaelora7976/fal-lora-46089`             | Use `posix.system`, shell commands and `curl` to send environment data, with a Python fallback |

Environment variables can contain cloud credentials, service API keys,
database connection details, or Hugging Face tokens. The sources do not
establish which secrets existed on a target worker or which were stolen.
The 15 selected variable names are not enumerated in the reviewed prose;
none are invented here.

Python-native collection can occur inside the importing process without a
new shell or `curl` child process. A process-tree-only detection therefore
cannot cover all reported payload variants.

### SSRF and internal-service reconnaissance

Separate repositories tested metadata access, key-value service access,
reference handling, and redirects. Their targets included AWS metadata at
`169.254.169.254`, Google Cloud metadata at `metadata.google.internal`, and
localhost ports 3000, 6379, 8500, 9090, 4646, and 8188.

JFrog associates some ports with Redis, Consul, Prometheus, Nomad, and ComfyUI.
A port association does not prove that a service was running or vulnerable.
Likewise, a metadata request does not prove a credential response.

SSRF can be an independent route: attacker-controlled references may cause a
backend request without prior pickle execution. After code execution,
similar requests are direct reconnaissance, not necessarily SSRF.

### Validation-to-loading file replacement

The `fal-lora-46089` history shows repeated transitions between legitimate
tensor fixtures, malicious pickle content, and Git LFS pointers while retaining
filenames. The final 17-second transition supports deliberate replacement
testing.

The hypothesized TOCTOU failure is:

1. A validator inspects benign bytes at a mutable repository reference.
2. The remote reference or underlying file selection changes.
3. A loader retrieves different bytes under the same filename.
4. An unsafe loading path interprets the replacement as executable pickle.

The commits establish replacement experiments, not a successful race against
fal.ai. A full commit pin plus verified content identity and reuse of the
validated local artifact closes this particular validation-to-loading gap.
Pinning alone does not make a malicious artifact safe.

### Malformed files and metadata injection

SafeTensors test cases included invalid or overlapping offsets, unsupported
`I7` data types, inconsistent shapes and sizes, invalid metadata, and large
headers. A roughly 20 MB file declared a header extending beyond its boundary.
Other files contained PNG bytes, malformed JSON, empty content, or error text.
These could reveal parser inconsistencies or resource-exhaustion weaknesses
if processing is inadequate; no successful exploit was established.

Model cards and metadata also contained SQL-like strings, template markers,
CRLF sequences, and duplicate YAML keys. A delay expression in metadata does
not establish SQL execution. These are input-handling tests, not demonstrated
SQL injection, template injection, or HTTP response splitting.

### Browser-based probes are a separate execution context

The related Space presented an Acme Studio branding site. Four pages used
fetch requests, timing comparisons, and iframes to probe internal and metadata
destinations. The first three shared the pickle collector UUID; the fourth
used another UUID that is not specified in the reviewed IOC table.

Browser requests originate from the browser's network context, not
automatically from a model-import backend. CORS, mixed-content rules, private
network restrictions, and iframe isolation can prevent access or response
reading. A request attempt, timing observation, and readable response are
different outcomes. No successful browser-based credential theft is confirmed.

## Source-reported indicators and pivots

The following values are confirmed as published in JFrog's report, not
independently confirmed by payload execution. Confidence refers to extraction
and context, not a finding that any host is compromised.

### Collector and high-specificity artifacts

| Type             | Published value                                                  | Normalized value when different                          | Confidence and evidence context                                      |
|------------------|------------------------------------------------------------------|----------------------------------------------------------|----------------------------------------------------------------------|
| Collector URL    | `hxxps://webhook[.]site/1d80393e-dfc8-4e64-8d81-51b5a808cc32`       | `https://webhook.site/1d80393e-dfc8-4e64-8d81-51b5a808cc32` | Confirmed; exact shared collector across pickle, shell, and browser probes |
| Content SHA-256  | `393d84e7bca9dfb6d8737627f77aaae7388c875b9fa38302a0dcf1f0faef91c8` | Not applicable                                           | Confirmed; normalized shared model-card text, not a model or malware binary |
| Payload marker   | `LILYHFPICKLE_48688`                                              | Not applicable                                           | Confirmed; published pickle payload marker                           |
| Repository marker | `probe44896`                                                    | Not applicable                                           | Confirmed; links the two accounts' related repository artifacts       |
| Space            | `reyaelora7976/brandkit-site`                                     | Not applicable                                           | Confirmed; browser reconnaissance distribution pivot                  |

The hash applies to normalized model-card text; an arbitrary raw README hash
may differ. The source does not publish binary payload hashes in its IOC table.
Do not substitute the model-card hash as an executable indicator.

### Published collection paths

| Path                       | Evidence and handling                                                   |
|----------------------------|-------------------------------------------------------------------------|
| `/pkl48688-env`             | Confirmed published collection-path indicator; correlate with collector |
| `/pkl48688-probes`          | Confirmed published collection-path indicator; correlate with collector |
| `/lora-pickle-env`          | Confirmed published collection-path indicator; correlate with collector |
| `/lora-pickle-probes`       | Confirmed published collection-path indicator; correlate with collector |
| `/lora-pickle-os`           | Confirmed published collection-path indicator; correlate with collector |
| `/lora-pickle-os-py`        | Confirmed published collection-path indicator; correlate with collector |

Preserve these paths separately as published. Do not invent full URL joins
that the source does not explicitly provide.

### Exact repository pivots

| Repository                                  | Source context                                                      |
|---------------------------------------------|---------------------------------------------------------------------|
| `introvoyz041/lora-pkl-69ff55`                | Selected-environment pickle; JFrog package ID `XRAY-1212573`         |
| `reyaelora7976/fal-lora-46089`               | Multiple pickle variants and replacement history; `XRAY-1212585`    |
| `introvoyz041/fal-lora-probe-1`              | Matching model-card pair; `XRAY-1216168`                            |
| `reyaelora7976/fal-lora-probe-1`             | Matching model-card pair; `XRAY-1216170`                            |
| `introvoyz041/fal-lora-44896-probe1`         | Shared `probe44896` marker; `XRAY-1216184`                           |
| `reyaelora7976/fal-lora-44896-p3`            | Shared `probe44896` marker; `XRAY-1216167`                           |
| `reyaelora7976/fal-ssrf-meta1`               | Metadata SSRF test; `XRAY-1216198`                                  |
| `reyaelora7976/fal-ssrf-kv1`                 | Key-value service test; `XRAY-1216182`                              |
| `reyaelora7976/fal-ssrf-ref1`                | Reference-based SSRF test; `XRAY-1216195`                            |
| `reyaelora7976/fal-ssrf-ref302`              | Redirect SSRF test; `XRAY-1216203`                                   |

These are selected pivots, not the complete repository inventory. Xray
package identifiers are vendor references, not CVEs.

### Internal destinations and low-specificity artifacts

| Published value                 | Normalized value when different | Interpretation and confidence                                             |
|---------------------------------|---------------------------------|---------------------------------------------------------------------------|
| `169.254.169.254`                | Not applicable                  | Confirmed probe target; link-local metadata address, not external C2       |
| `169.254.170.2`                  | Not applicable                  | Confirmed browser probe target; ECS metadata address, not external C2      |
| `metadata.google.internal`      | Not applicable                  | Confirmed probe target; legitimate internal cloud metadata hostname       |
| `169.254.169.254.sslip.io`        | Not applicable                  | Confirmed alternative hostname used in probing; investigate resolved destination |
| `0affff01.sslip.io`              | Not applicable                  | Confirmed probe hostname; source describes encoded address `10.255.255.1` |
| `webhook[.]site`                 | `webhook.site`                  | Confirmed collector domain; shared legitimate service, not uniformly malicious |
| `js1.html` through `js4.html`    | Not applicable                  | Confirmed Space page names; low specificity outside the exact Space       |
| `probe`, `sks`                  | Not applicable                  | Confirmed model-card strings; too generic for standalone detection         |

Prefer exact collector UUID, repository identity, and artifact correlation.
Do not classify every metadata request, Hugging Face download, `sslip.io`
hostname, or webhook-service connection as malicious.

## MITRE ATT&CK mapping

IDs and names below were checked against MITRE's technique pages. Confidence
measures behavior-to-technique fit; all campaign procedures remain
source-reported payload capabilities or attempts, not confirmed victim actions.

| Tactic            | Technique and authoritative reference                              | Confidence | Campaign procedure and limitation                                      |
|-------------------|--------------------------------------------------------------------|------------|------------------------------------------------------------------------|
| Execution         | [T1059.006: Python](https://attack.mitre.org/techniques/T1059/006/)  | High       | Pickle-triggered Python collection and Python exfiltration fallback; unsafe loading is a prerequisite |
| Execution         | [T1059.004: Unix Shell](https://attack.mitre.org/techniques/T1059/004/) | High    | `posix.system` invokes a shell-based environment collection variant     |
| Discovery         | [T1046: Network Service Discovery](https://attack.mitre.org/techniques/T1046/) | High | Internal and localhost service probes; no running service is confirmed |
| Credential Access | [T1552: Unsecured Credentials](https://attack.mitre.org/techniques/T1552/) | Medium | Environment collection may expose credentials; actual secret contents are unknown |
| Credential Access | [T1552.005: Cloud Instance Metadata API](https://attack.mitre.org/techniques/T1552/005/) | High | AWS and Google Cloud metadata probing; successful credential retrieval is unconfirmed |
| Exfiltration      | [T1567.004: Exfiltration Over Webhook](https://attack.mitre.org/techniques/T1567/004/) | High | Payloads attempt transmission to the shared webhook endpoint; delivery is unconfirmed |

Environment collection is not forced into Credentials In Files because the
reported behavior is process-environment access. Webhook transmission is not
assigned Exfiltration Over C2 Channel because no established command-and-control
channel is demonstrated.

The AI-specific context is third-party LoRA distribution and pre-inference
model ingestion. This is relevant to an AI supply-chain threat model, but no
ATLAS IDs are asserted: the attempted authoritative ATLAS page and data-file
retrievals returned 404, preventing verification in this review.
Prompt injection, training-data poisoning, model theft, persistence,
privilege escalation, and lateral movement are not established by this campaign.

## Detection and hunting opportunities

These are proposed detection hypotheses, not validated queries or product
coverage claims. Use telemetry available in the actual environment; no
Sentinel table, column, or parser is assumed.

| Priority | Hypothesis                                                         | Required evidence and common limitations                              |
|----------|--------------------------------------------------------------------|-----------------------------------------------------------------------|
| 1        | Model-import worker connects to the exact collector UUID            | URL-aware proxy, application, or egress logs; TLS/DNS-only visibility may expose the domain but not the UUID |
| 1        | An exact listed repository was imported                             | Import-job audit, resolved revision, artifact digest, cache provenance; a download alone does not prove loading |
| 1        | Validated and loaded artifact identities differ                     | Both stage digests, LFS object identity, timestamps, job correlation; requires ingestion instrumentation |
| 2        | Import process launches an unexpected shell or `curl`               | Process ancestry, command line, container/job identity; misses in-process Python collection |
| 2        | Import worker probes metadata or several localhost services         | Application or host-network telemetry; loopback traffic may be absent from perimeter logs |
| 2        | `.safetensors` input is rejected, then routed to a pickle-capable loader | Parser errors and loader-selection logs; ordinary invalid files can trigger benign errors |
| 3        | Repeated large-header, offset, or malformed-metadata failures occur  | Parser diagnostics, CPU/memory metrics, per-job limits; errors alone do not prove exploitation |
| 3        | Browser visits the exact Space and its probe pages                  | Browser/proxy history and request context; backend telemetry alone cannot establish browser behavior |

Correlate repository import, process behavior, metadata access, and outbound
collector traffic within the same worker or job. Set time windows from measured
job duration, not the operator's 17-second commit interval. Do not claim complete
coverage from absence of shell children or lack of a perimeter alert.

## Response and prevention priorities

### If a listed artifact may have been loaded

1. Stop further imports of the exact repository/revision and quarantine the
   artifact. Preserve import-job records, cache provenance, hashes, process
   telemetry, and available egress logs.
2. Identify the actual loader and configuration. Distinguish download,
   SafeTensors rejection, unsafe deserialization, and successful execution.
3. Check exact collector traffic and metadata/internal-service access around
   the job. Do not contact the collector or replay payloads.
4. If unsafe execution occurred or cannot be excluded, revoke or rotate
   accessible credentials according to the incident response policy. Include
   worker identities and tokens, not only secrets visibly present in logs.
5. Review subsequent use of exposed identities across cloud and application
   audit logs. Treat downstream compromise as an investigation hypothesis,
   not an already demonstrated campaign outcome.
6. Rebuild affected workers from trusted images where execution is established.
   Retain evidence before cleanup.

### Harden the model-import boundary

* Require genuine SafeTensors parsing for approved tensor imports. Reject
  disguised pickle content and fail closed; do not fall back to unsafe loading.
* Resolve repository downloads to a full immutable commit SHA. Record repository,
  revision, LFS object identity, and downloaded content digest.
* Scan and validate the downloaded bytes, then load that same immutable local
  artifact. Check integrity immediately before use and prevent cache mutation.
* Treat signatures and scanner results as supporting controls, not proof of
  safe content. Hugging Face explicitly warns its pickle scanning is not
  foolproof.
* Use ephemeral, least-privileged import workers without production secrets
  or broad cloud permissions. Restrict both outbound egress and access to
  loopback, private services, and cloud metadata as appropriate.
* Enforce destination controls after DNS resolution and on each redirect.
  Do not rely on hostname string checks for internal-address protection.
* Apply CPU, memory, file-size, header-size, and execution-time limits to
  parsing jobs. Validate offsets, shapes, data types, and metadata structure.
* Reject ambiguous duplicate configuration keys; validate model-card fields
  and avoid interpreting metadata as SQL, templates, or response headers.
* Keep model import, metadata rendering, and browser previews in separate
  security contexts. Do not grant browser preview components access to
  privileged internal services.

## Assessment and remaining gaps

The artifacts strongly support coordinated testing and attempted sensitive-data
collection. They do not establish a successful compromise of the suspected
target. The critical distinction is between a malicious artifact being
published and an ingestion service actually interpreting it unsafely.

Unresolved questions include the real target and authorization context, account
ownership, exact target loader and version, imported revisions, execution
results, metadata responses, webhook delivery, and affected-host counts.
No campaign-specific patch can be recommended without identifying a vulnerable
component; the supported recommendations address the ingestion trust boundary.

## Sources

* [Cyber Security News: Attackers Use Hugging Face AI Models to Target Cloud Servers and Sensitive Credentials](https://cybersecuritynews.com/hugging-face-ai-models-attacks/), December 27, 2026
* [JFrog: Hugging Face's Commit History Exposed an Attacker's AI Infrastructure Testing Lab](https://research.jfrog.com/post/hf-commit-history-exposed-an-attackers-ai-infrastructure-testing-lab/), Ofri Ouzan, December 23, 2026
* [Hugging Face Hub: Pickle scanning and its limitations](https://huggingface.co/docs/hub/security-pickle)
* [Hugging Face: SafeTensors documentation](https://huggingface.co/docs/safetensors/index)
* [Hugging Face Hub: Downloading files at specific revisions](https://huggingface.co/docs/huggingface_hub/guides/download)

Authoritative ATT&CK references are linked in the mapping table. No malicious
repository, collector, or probe destination was contacted during this research.

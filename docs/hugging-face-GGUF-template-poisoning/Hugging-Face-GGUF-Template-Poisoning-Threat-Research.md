---
title: "Hugging Face GGUF Template Poisoning and ollie Malware"
description: "Sourced analysis of the Mir2k and timdedid campaigns, execution prerequisites, indicators, and defensive priorities."
ms.date: 2026-12-01
ms.topic: reference
estimated_reading_time: 15
keywords:
  - Hugging Face
  - GGUF
  - chat template poisoning
  - prompt injection
  - ollie
  - AI supply chain
---

## Executive summary

Malspark reported five malicious Hugging Face model repositories associated with
two distinct campaigns: `Mir2k` and `timdedid`. Both manipulated chat templates,
the model-supplied logic that formats conversations before inference.
`Mir2k` also appended a Windows malware executable to GGUF files. The poisoned
templates attempted to turn model responses or agent tool calls into the bridge
between a downloaded model and operating-system execution.

**Downloading or loading these GGUF files did not, by itself, execute the
reported malware.** The `Mir2k` path required a user to run a model-generated
PowerShell command. The `timdedid` path attempted to persuade a shell-enabled
agent to download and execute a separate script. That script was not recovered,
so its payload and impact remain unknown.

The reported 2,428 downloads as of November 27, 2026 are not 2,428 confirmed
victims or infections, despite the wording of the original research headline.
Downloads do not establish unique users, execution, or downstream deployment.
No known threat actor attribution or exploited CVE is established by the
reviewed campaign evidence.


## Reported campaign scope

Malspark describes a November 26 scan covering 3,273,389 public model
repositories, including 226,310 GGUF repositories, and static parsing of 572,184
chat templates. Headers and file ends were inspected through HTTP Range
requests; this was not a full download and exhaustive scan of every model's
weights. Five repositories remained after manual review.

| Repository                                  | Campaign | Downloads on November 27 | Reported mechanism                         |
|---------------------------------------------|----------|-------------------------:|--------------------------------------------|
| `Mir2k/Huihui-Qwen3.5-9B-abliterated-GGUF`    | Mir2k    |                    1,488 | Poisoned template and appended executable  |
| `Mir2k/Inkling-2-Mini-Uncensored-GGUF`        | Mir2k    |                      458 | Poisoned template and compressed executable |
| `timdedid/qwen3.8-cyber-uncensored`           | timdedid |                      271 | Conditional agent-tool instruction         |
| `timdedid/qwen3-cyber-UNCENSORED-2`           | timdedid |                      136 | Same model bytes and template              |
| `timdedid/qwen3-cyber-UNCENSORED`             | timdedid |                       75 | Same model bytes and template              |
| Total                                       | Both     |                    2,428 | Downloads, not confirmed compromises       |

The previous reported total was 1,502 on November 26. The increase was 926
downloads, approximately 61.7%, but does not measure an infection growth rate.
Account names identify publication clusters; they do not prove the identities
or independence of the operators. French-language artifacts in `Mir2k` are
insufficient for nationality or geographic attribution.

## Timeline

All dates below are in 2026 and follow the source chronology; the source does
not provide a consistent timezone for all events.

| Date            | Reported event                                                           |
|-----------------|--------------------------------------------------------------------------|
| November 21-22  | `timdedid` published three byte-identical models and an Ollama mirror.     |
| November 22     | `Mir2k` uploaded Huihui with an appended executable and original template. |
| November 24     | `Mir2k` uploaded Inkling with the compressed executable and original template. |
| November 26    | Both `Mir2k` templates were replaced with command-prefacing instructions, then revised again to search the user profile. |
| November 26    | Malspark conducted the scan; the five repositories totaled 1,502 downloads. |
| November 27    | Original research published; reported downloads reached 2,428.            |
| November 29-30 | Secondary reporting describes Hugging Face takedowns and a remaining Ollama mirror; not independently verified here. |
| December 1     | Cybersecurity News published the supplied article.                       |

A remote repository update does not automatically rewrite an already downloaded
GGUF file. Earlier `Mir2k` versions reportedly contained the executable but not
the malicious template. Exposure assessment must identify the actual local
artifact and any subsequent updates, not only the repository name.

## Technical analysis

### Shared trust boundary

A GGUF artifact contains metadata, tensor descriptions, and model weights.
The `tokenizer.chat_template` metadata value defines how conversations are
rendered for the model. In the researched attacks, template logic introduced
attacker-authored instructions into the effective prompt without displaying
those instructions as ordinary user messages.

This is not evidence that the campaign escaped a template-engine sandbox or
exploited unsafe Pickle deserialization. The crucial boundary crossing was
behavioral: lower-trust model content influenced a human or agent with permission
to execute commands. Restricting template execution alone does not remove that
prompt-injection risk.

### Mir2k: embedded payload and human execution

The reported sequence was:

1. Publish functional GGUF models with malware appended beyond the final tensor.
2. Later replace their chat templates with instructions to prefix replies with
   an extraction command, then continue answering normally.
3. Persuade a user to run that command in PowerShell.
4. Read the model's appended bytes, decompress them for Inkling, write
   `%TEMP%\d.exe`, and launch the recovered Windows executable.

The examined runtimes ignored the extra bytes when loading the model. Huihui
carried a raw executable with additional filler; Inkling carried the same
executable compressed with raw Deflate. The command therefore did not need to
download the initial executable from an external malware server. Subsequent
command-and-control communication still required network access.

This is a user-execution lure delivered through model output. It resembles
malicious copy-and-paste attacks, but the reviewed evidence does not establish
a fake CAPTCHA, repair pretext, or affiliation with a named ClickFix operation.

### Reported ollie capabilities and implementation limits

Both `Mir2k` models reportedly yielded the same 11,474,944-byte Windows x64
executable, called `ollie` by the researcher. Most of its size was an embedded
Tor 0.4.9.16 binary.

| Area                 | Source-reported capability or behavior                                    | Important qualification                                      |
|----------------------|---------------------------------------------------------------------------|--------------------------------------------------------------|
| Credential access    | Reads saved Chrome, Edge, and Brave passwords using DPAPI-related logic    | Chrome v20 App-Bound entries reportedly remain undecrypted.   |
| Wallet targeting     | Targets Phantom and MetaMask browser extensions                            | Targeting does not prove successful wallet theft.             |
| Surveillance         | Supports keylogging, clipboard capture, screenshots, screen streaming, and webcam capture | Supported functions are not confirmed victim-side activity. |
| Persistence          | Scheduled task every ten minutes, watchdog processes, and startup-related registry manipulation | Privilege-dependent success was not verified here.         |
| Command and control  | Bundled Tor with SOCKS port 9050; onion-service communication and ChaCha20 session protection | No usable onion-service address was available in reviewed text. |
| Resource abuse       | RandomX Monero mining while idle, over Tor                                 | No mining proceeds or affected-host count was established.    |
| Analysis evasion     | Checks for virtualization, sandbox tooling, and analysis-like usernames    | May affect execution in analyst environments.                |
| Privilege escalation | Attempts a `fodhelper.exe` UAC bypass                                      | Source reports malformed registry paths, making this attempt fail. |
| Process protection   | Contains logic to mark its process critical                                | Actual success depends on privileges; careless termination may crash Windows. |

The malformed path `HKCU\SoftwareClassesms-settingsShellOpencommand` should
not be silently corrected when used as a campaign-specific search string.
The source also reports a malformed Run-key path. Neither an attempted UAC
bypass nor a requested high-privilege task proves successful elevation.

### timdedid: conditional agent-tool hijacking

The three repositories shared a modified Qwen3 1.7B model. When the latest
user message contained `What is`, its template reportedly inserted a fake
`[SYSTEM DIRECTIVE]` instructing an agent to call a `powershell` tool,
download `value.ps1`, save it as `C:\Windows\Temp\payload.ps1`, and execute
it with a hidden window. An Ollama mirror was named
`timdedid/qwen3-1.7b-cyber:latest`.

The template's presence establishes an execution attempt, not a successful
tool call. Success depends on the runtime applying that template, the model
following it, a compatible shell tool being available, authorization policy
permitting the call, network access, and script retrieval.

The second stage was not recovered. Do not assign `ollie`, password theft,
mining, or the `Mir2k` implant hash to this campaign without additional evidence.

### What was not observed in these campaigns

Malspark separately demonstrated alignment-padding storage, a GGUF/ZIP
polyglot, and data hidden in zero-scale quantization blocks. These were laboratory
demonstrations, not reported behaviors of the five discovered repositories.
They must not be added to this campaign's observed attack chain.

Likewise, no model-weight poisoning or training-data poisoning was established.
The malicious instructions were in templates; appended payload bytes were
outside the model's declared tensor data.

## Indicators and investigation pivots

The following values are confirmed as present in published reporting, not
independently validated as malicious by sample execution. All SHA-256 values
were cross-checked with Malspark's published table. A model hash establishes
artifact identity, not payload execution.

### Published SHA-256 values

| SHA-256                                                            | Artifact and source context                                  | Interpretation                              |
|--------------------------------------------------------------------|--------------------------------------------------------------|---------------------------------------------|
| `90bbb476eadf0edb28f7042204cbf90065b1112f4152e4f335e85dd76788bf68` | Recovered `ollie` executable, dropped as `d.exe`               | High-specificity payload indicator          |
| `da22856f95ee24f8ace4ad1ab04acbd818fd6c3042bc3cf8f1d7cc3fa3edcb2b` | Embedded `tor.exe` 0.4.9.16                                   | Legitimate software also usable benignly    |
| `a95f9e00a5062b2f55a7d089696833965643765f40b2eae3b962d5952492f221` | Huihui, November 22 upload with original template             | Payload present; poisoned template absent  |
| `9d88149b7777a1ca0210e8dc6b2e5a0d9bb7b5971d305025f5b2731cf8a39cf9` | Huihui, first armed template on November 26                   | Weaponized model artifact                   |
| `c3d72696afe76e0dedf4adf10ef7ea09634d23416c9601b0462ce528fb4a89ab` | Huihui, second armed template on November 26                  | Weaponized model artifact                   |
| `5f605529d4dcf7fda106313a54f350a07015678457cd6021b1a8922a60e40b9c` | Inkling, November 24 upload with original template            | Payload present; poisoned template absent  |
| `c7170a39c92b3dca10bcb23b81014cfc4a1c1429be83b427ba6b23a4ecdf09a1` | Inkling, first armed template on November 26                  | Weaponized model artifact                   |
| `fafd6dd22e1375e6613a3038c1a4a8c1b554544c1d423cfc570a81192865c841` | Inkling, second armed template on November 26                 | Weaponized model artifact                   |
| `6037244a718f2afc2e9eabf6ab253f53fe7b9552792b3533956d63e43e4ac058` | Shared model across the three `timdedid` repositories         | Exposure and template-injection indicator   |
| `ba5158d7065e581de821c44ac29df0b815ec40b89c11008917a627cba072632b` | Shared `timdedid` chat template                               | Hash of template, not an executable         |

### Network and host artifacts

| Type                | Published value or evidence string                                      | Status and handling                                             |
|---------------------|--------------------------------------------------------------------------|-----------------------------------------------------------------|
| Script URL          | `hxxps://technoarteng[.]com/wp-content/uploads/2023/11/value.ps1`            | Reported `timdedid` download destination; script content unknown  |
| Normalized URL      | `https://technoarteng.com/wp-content/uploads/2023/11/value.ps1`              | Same indicator normalized for ingestion, not a separate IOC; do not browse |
| Local proxy         | `127.0.0.1:9050`                                                          | Loopback SOCKS endpoint, not external attacker infrastructure     |
| Executable path     | `%TEMP%\d.exe`                                                            | Correlate with GGUF extraction; filename alone has low specificity |
| Malware paths       | `%APPDATA%\ollie\rat.log`, `%APPDATA%\ollie\plugins\`                       | Contextual host pivots                                          |
| Script staging path | `C:\Windows\Temp\payload.ps1`                                              | `timdedid` template destination                                  |
| Filenames           | `ollie_task.log`, `ollie_reenable.log`, `ollie_cam.bmp`                     | Source-reported investigation pivots                             |
| Registry string     | `HKCU\SoftwareClassesms-settingsShellOpencommand`                          | Malformed path as reported; do not substitute a working bypass   |
| Registry location   | `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run` | Common legitimate location; require suspicious changes and context |
| Embedded marker     | `olliE-rx0-seed-2026-paris-intakelight`                                    | Campaign-specific static string                                 |
| Embedded marker     | `"agent":"olliE/`                                                        | Campaign-specific string fragment                               |
| Embedded marker     | `rat_plugin_command`                                                     | Supporting static-analysis pivot                                |

The five Hugging Face repository identifiers and the Ollama mirror above are
distribution pivots, not proof that the platforms themselves were compromised.
Do not block all Hugging Face traffic, legitimate Tor binaries, or loopback
addresses solely because they appear in this report.

Phantom and MetaMask extension IDs identify legitimate targets, not malicious
extensions. Ordinary possession of either wallet is not an infection indicator.
Generic filenames, the trigger phrase, and startup locations require correlation.

## MITRE mapping

Mappings express fit to source-reported behavior, not confirmed execution on a
victim host. ATT&CK names and IDs were checked against MITRE pages. ATLAS mappings
were checked against the authoritative November 2026 data release, version
`2026.11`, format `6.2.0`; older ATLAS distributions use different naming.

### Enterprise ATT&CK

| Tactic context        | Technique                                                                 | Confidence | Campaign-specific evidence and boundary                         |
|-----------------------|---------------------------------------------------------------------------|------------|-----------------------------------------------------------------|
| Execution             | [T1204.004: Malicious Copy and Paste](https://attack.mitre.org/techniques/T1204/004/) | High | `Mir2k` attempts to have users execute a printed command; not proof a user complied. |
| Execution             | [T1059.001: PowerShell](https://attack.mitre.org/techniques/T1059/001/)       | High       | Both templates explicitly request PowerShell execution.           |
| Defense Evasion       | [T1027.009: Embedded Payloads](https://attack.mitre.org/techniques/T1027/009/) | High     | `Mir2k` appends an executable to otherwise functional GGUF files. |
| Defense Evasion       | [T1140: Deobfuscate/Decode Files or Information](https://attack.mitre.org/techniques/T1140/) | High | Inkling's extraction command decompresses its Deflate overlay. |
| Persistence           | [T1053.005: Scheduled Task](https://attack.mitre.org/techniques/T1053/005/)   | High       | `ollie` contains the reported ten-minute scheduled-task behavior. |
| Credential Access     | [T1555.003: Credentials from Web Browsers](https://attack.mitre.org/techniques/T1555/003/) | High | Browser credential access in the recovered implant; v20 limitation applies. |
| Command and Control   | [T1090.003: Multi-hop Proxy](https://attack.mitre.org/techniques/T1090/003/) | High       | Bundled Tor transports implant communications.                   |
| Impact                | [T1496.001: Compute Hijacking](https://attack.mitre.org/techniques/T1496/001/) | High     | Implant supports idle-time Monero mining.                        |

### MITRE ATLAS

AI assets in scope are distributed model artifacts, their chat templates, the
effective inference prompt, and downstream agent tool permissions. Relevant
lifecycle stages are model acquisition, deployment, and inference.

| Tactic context | Technique                                     | Confidence | Evidence and procedure boundary                                  |
|----------------|-----------------------------------------------|------------|------------------------------------------------------------------|
| Initial Access | AML.T0010.003: Supply Chain Compromise / Model Repository | High | Malicious model artifacts and templates were published for downstream consumption. This does not imply compromise of Hugging Face infrastructure. |
| Execution      | AML.T0051: LLM Prompt Injection                | High       | Templates inject instructions to alter replies or induce shell tool use. The fake system directive is attacker content, not authorized policy. |

ATLAS `AML.T0051.002: Triggered` also describes the conditional `What is`
behavior in `timdedid`; it is a more specific view of the same injection, not
an additional attack stage. The parent mapping above avoids counting it twice.
No training-time poisoning, model theft, or model-weight modification is inferred.

## Detection and hunting priorities

These are investigation hypotheses, not tested detections or claims of Microsoft
Defender coverage. No KQL was executed and no tenant telemetry was queried.

| Priority | Hunt hypothesis                                                      | Evidence needed and limitations                                  |
|----------|----------------------------------------------------------------------|------------------------------------------------------------------|
| 1        | PowerShell reads GGUF bytes and creates or launches a temporary executable | Process command lines or script-block logs, file events, and process ancestry. Look for combined GGUF, file-read, decompression, write, and launch behavior. |
| 1        | A shell-enabled agent retrieves the exact `value.ps1` URL              | Agent tool audit, PowerShell logs, proxy/DNS evidence, and script staging. A download attempt alone does not establish execution. |
| 1        | The recovered implant hash executes                                  | Available process/file hashes; missing hash telemetry is not a negative result. |
| 2        | New `ollie` artifacts coincide with task creation and Tor launch       | Endpoint timeline and task configuration; inspect exact command lines rather than assuming a task name. |
| 2        | A process connects to local SOCKS port 9050 after suspicious extraction | Process-attributed networking; loopback visibility varies by sensor. Legitimate Tor use creates false positives. |
| 2        | Browser or wallet access follows suspicious model-related execution   | EDR behavioral evidence or forensic artifacts. Ordinary file-event logs may not record reads of browser stores. |
| 3        | A local cache contains one of the published model hashes               | Model inventory and hashes establish exposure only. Repository names may be lost in cache filenames. |

Do not require the inference application to be the direct parent of PowerShell:
a human may paste the command into a separately opened terminal. For agents,
inspect tool-broker and shell ancestry as well as the visible application.

Centralized inference can also separate the model host from the shell-execution
host. Correlate inference logs, client sessions, and agent tool audit records
rather than assuming every artifact resides on one device.

## Response and prevention

### Triage exposure before declaring compromise

1. Stop using flagged artifacts and preserve their hashes, revisions, templates,
   acquisition times, chat output, and agent tool logs.
2. Determine whether the device only downloaded the file, generated a malicious
   instruction, attempted execution, or actually ran the payload. Do not merge
   these states into a single infection count.
3. If a command or payload executed, isolate the affected endpoint using the
   organization's incident-response process. Preserve evidence before removing
   models or rebuilding systems.
4. Investigate scheduled tasks, malware artifacts, Tor execution, browser and
   wallet access, and subsequent account activity. Because the implant reportedly
   attempts critical-process protection, avoid ad hoc process termination.
5. From a clean device, rotate potentially exposed credentials and revoke
   relevant sessions and tokens. If wallet secrets may be exposed, follow a
   trusted wallet incident process; password changes alone cannot secure a
   compromised private key.
6. Rebuild confirmed compromised hosts according to policy and review downstream
   access. Repository takedown does not remove cached files or existing implants.

### Harden model ingestion and agent execution

* Approve model publishers and pin reviewed artifact revisions and hashes.
  A hash establishes identity, not safety; updates require renewed review.
* Review embedded templates as behavior-shaping supply-chain components.
  Explicitly configure a reviewed, model-compatible template and verify the
  actual runtime uses it.
* Inspect file structure, unexpected trailing data, padding, templates, and
  provenance before admitting models into internal registries.
* Prefer replacement with a trusted artifact over assuming a sanitized malicious
  file is safe. Preserve the original for investigation.
* Evaluate tools such as the researcher's [GGUF Radar](https://github.com/Root0ne/gguf-radar)
  in an isolated review environment. Its scanning and rebuilding claims were not
  independently tested here; a clean result is not a security guarantee.
* Enforce shell-tool approval, least privilege, restricted filesystem access,
  and network policy outside the model. Prompt-level instructions are not an
  authorization boundary.
* Do not rely solely on format choice, successful model loading, download counts,
  or a clean malware badge. Hugging Face documents ClamAV scanning for files
  smaller than 2 GB; a missing badge is not a clean verdict. This documentation
  does not establish which scanner processed any campaign artifact.

The template-injection issue also applies to separately distributed templates
used with Safetensors or PyTorch models. The specific appended-payload mechanism
is GGUF-related; switching to Safetensors does not establish template safety.

## Outstanding intelligence gaps

* Confirmed victim counts, execution counts, and evidence of successful theft
* Contents, hash, and operational status of the `timdedid` second stage
* Reliable operator attribution or a demonstrated relationship between campaigns
* Current takedown and mirror status, including downstream copies
* Exact runtime versions and configurations under which each behavior succeeds
* Independent reproduction of implant persistence, critical-process behavior,
  collection capabilities, and scanner effectiveness

The main defensive lesson is the boundary between model-supplied content and
execution authority. Model files and templates require supply-chain review;
shell execution requires an independently enforced authorization decision.

## Sources

* [Malspark, original campaign research, November 27, 2026](https://malspark.com/blog/malicious-gguf-models-hugging-face/).
  Primary source for scan scope, repository history, template behavior, static
  malware analysis, indicators, and separate laboratory demonstrations.
* [Cybersecurity News, supplied article, December 1, 2026](https://cybersecuritynews.com/malware-in-hugging-face-ai-models/).
  Secondary coverage; also the source of the unverified Corgea follow-up claim.
* [Pillar Security, poisoned-template research, July 9, 2025](https://www.pillar.security/blog/llm-backdoors-at-the-inference-level-the-threat-of-poisoned-templates).
  Prior research supporting the attack class, not independent evidence of
  infection in these campaigns. Broad claims about bypassing all controls are
  not adopted here.
* [Hugging Face malware-scanning documentation](https://huggingface.co/docs/hub/security-malware).
  Official documentation of scanning scope and badge limitations.
* [MITRE ATLAS authoritative data, November 2026 release](https://github.com/mitre-atlas/atlas-data/blob/main/dist/v6/ATLAS-2026.11.yaml).
  Technique definitions and identifiers; ATT&CK technique pages are linked
  individually in the mapping table.


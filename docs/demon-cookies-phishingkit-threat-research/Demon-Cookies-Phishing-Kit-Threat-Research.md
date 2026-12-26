---
title: "Demon Cookies Phishing Kit: Evidence-Grounded Threat Research"
description: "Evidence-grounded research on Demon Cookies phishing, campaign indicators, attack flow, and defensive response."
ms.date: 2026-12-26
permalink: /docs/demon-cookies-phishingkit-threat-research/Demon-Cookies-Phishing-Kit-Threat-Research.html
keywords:
  - Demon Cookies
  - Microsoft 365
  - AiTM phishing
  - calendar phishing
  - session theft
  - threat research
estimated_reading_time: 20
---

## Scenario Summary

ZeroBEC describes a Microsoft 365 phishing campaign beginning with a December 11, 2026 email whose plain-text body said “e-Sign Delivered.” A funding-agreement PDF and a payment-reminder calendar invitation carried the same document link on `noacss[.]pk`. The link led to a fake Adobe signing experience, a locally implemented document-verification challenge, and ultimately a Microsoft 365 sign-in lookalike. ZeroBEC classifies Demon Cookies as an adversary-in-the-middle (AiTM) phishing kit capable of account takeover despite MFA. That classification is reported rather than independently reproduced here.

The primary report supplies researcher browser/code observations and two near-sequential Microsoft 365 sign-ins for one account. The second sign-in IP, `94[.]154[.]32[.]198`, also hosted a branded operator panel on port `8443`. Those observations establish an infrastructure association; the published material does not establish the exact cookie-capture/replay mechanism, victim MFA method, or causal sequence connecting the browser trace to the account sign-ins.

The distinctive exposure concern is the combined email-and-calendar lure: the vendor counted eight copies of one URL across three MIME parts, with an invitation alarm that could re-expose the link on December 13 if honored by the client. Neither reminder delivery nor additional victim interaction is demonstrated. Secondary reports from The Hacker News and CSO rely on ZeroBEC, so they do not turn the single primary investigation into multiple independently validated incidents.

## Key Research Findings

- **Dated primary evidence:** ZeroBEC's article was published and modified on December 22, 2026, as checked by the parent researcher against visible text and raw HTML `BlogPosting`, `datePublished`, and `article:published_time` metadata. This supports the source date, not a claim that the kit first existed on that date.
- **One URL, multiple containers:** The vendor counted eight instances of the document URL: two PDF link annotations, three calendar fields (`DESCRIPTION`, `URL`, and `CONFERENCE`) in the `multipart/alternative` calendar part, and three corresponding fields in a duplicate ICS attachment. The calendar MIME part reportedly matched the attached ICS byte-for-byte. These are repeated placements of one destination, not eight separate destinations.
- **Calendar parsing matters:** The `CONFERENCE` content line was folded across the hostname/path. Proper unfolding recovers the complete link; a simple physical-line regex can miss two of the eight occurrences. RFC 5545 section 3.1 independently defines iCalendar line unfolding, but does not corroborate this campaign.
- **Conditional re-engagement:** A `VALARM` trigger of `-PT15M` could surface the payment meeting reminder on December 13, fifteen minutes before the scheduled meeting, if the calendar client honors it. A configured alarm is not proof that a reminder was delivered or clicked.
- **Adobe-themed staging:** The `/esign` destination led to `/esign/secureshare.html` on the same host. The fake Adobe experience accepted an arbitrary email as “confirmed,” so that display state did not establish validation against a legitimate identity service.
- **Local fallback challenge:** `secureshare.js` used `API_BASE` for a POST to `office_poll.php`. When the POST failed, `generateCodeClientSide` generated a nine-character code, stored a record in `sessionStorage`, and attempted storage in `localStorage`. `secureshare_active_sid` referenced a `secureshare_client_` record containing the email, code, status, and timestamps. These identifiers are behavioral context, not unique kit signatures.
- **Fifteen-minute document gate, not cloud-session lifetime:** Although `SESSION_DURATION_MS` specified thirty minutes, `SESSION_EXPIRY_SECONDS` was `900` and the observed record timestamp difference was `900000` milliseconds. The observed local challenge therefore had a fifteen-minute window. This says nothing about the lifetime of a Microsoft 365 session or access token.
- **Verification is local:** The `verify.html` popup checked an unexpired record and matching code, updated the local status, and used `postMessage` to notify the original window before redirecting onward. This document code is not a Microsoft OAuth device code, and the sequence does not demonstrate a device-code authorization grant.
- **Configured and observed hosts differ:** The script's configured `FINAL_REDIRECT_URL` fallback was `av[.]f1maimigp[.]com`, while the actual Microsoft 365 lookalike destination observed by the researcher was `98oiukjq[.]f1maimigp[.]com`. Sibling-host investigation should be scoped and supported by tenant evidence; the observation does not justify automatically declaring every host under the parent domain malicious.
- **Sign-in/panel association:** ZeroBEC reported two near-sequential sign-ins for the same account; the second used `94[.]154[.]32[.]198`. That IP hosted a Flask/Werkzeug panel on port `8443` with a six-digit operator authenticator and Demon Cookies branding. A panel login control is not the victim's Microsoft MFA method.
- **AiTM mechanism remains partly unobserved:** The vendor classifies the kit as AiTM and describes takeover despite MFA, but publishes no raw cookie capture, replay trace, upstream proxy endpoint, or victim MFA method. The researcher browser trace is not a complete victim execution timeline.
- **Code overlap does not establish attribution:** The vendor found seven shared function identifiers and eleven shared variable identifiers with DEBULL, with several normalized functions exceeding 95% text similarity. Generic identifiers, reused templates, and textual similarity do not establish common operators, exclusive lineage, or attribution.
- **Comparison flow is not a Demon capability:** A separate DocuSign-themed comparison variant pointed to JIVS and shared `office_poll.php`. This is not evidence that Demon Cookies supports JIVS or device-code flows; no comparison-kit indicators are imported into this report.
- **AI assistance is only a hypothesis:** A design brief left in panel code prompted an AI-assistance hypothesis. It does not prove an AI-specific attack procedure, a particular model, or an attributed development process.
- **Infrastructure geography is not victim geography:** Seven reported panel IPs were geolocated across France, Turkey, Germany, the Netherlands, Romania, Spain, and Singapore; only the French IP appeared in the described account logs. This does not establish seven campaigns, seven customers, operator nationality, or victims in those countries.
- **Scale and containment remain uncertain:** The reviewed material does not disclose an organization total, victim-account total, loss amount, success rate, kit price, sales channel, seller identity, Telegram handle, or demonstrated subscription model. ZeroBEC describes blocking the lure and also describes account sign-in evidence; the precise containment/sign-in chronology and outcome are unresolved, so “all theft prevented” would be unsupported.
- **Exclude unrelated numbers:** The Hacker News's adjacent discussion of NovaTokens' seventy panels and Jugged's approximately $350 bot/forty-bank coverage is not Demon Cookies evidence. Microsoft's 2022 discussion of more than 10,000 organizations is likewise historical AiTM context, not Demon Cookies scale.

## Extracted IOCs

The following extraction result has been formatted without inline citations. Its “confirmed” label means campaign association in the vendor source, not independently validated maliciousness or current availability. The parent researcher checked the eight indicator values, eleven infrastructure leads, and three hash roles against the source, recovering row labels from raw HTML where markdown conversion had lost them. No artifacts were acquired and no hashes were recomputed.

### IOC Extraction Result

Summary: 8 vendor-reported campaign indicators (2 URLs, 2 domains, 1 IPv4 address, 3 SHA-256 hashes) were extracted without independent validation; network values remain defanged, and 11 infrastructure leads remain uncertain.

Confirmed Indicators:

| Type | Extracted Value | Normalized Value | Confidence | Evidence | Notes |
| --- | --- | --- | --- | --- | --- |
| URL | `hxxps://noacss[.]pk/dev/assets/hgh/esign` | Same; defanged | Moderate; vendor-reported | PDF/calendar destination in supplied ZeroBEC IOC-table transcription. | Role: lure destination. Reported 2026-12-22; no live availability validation. Prefer full path over host-only blocking. |
| URL | `hxxps://noacss[.]pk/dev/assets/hgh/esign/secureshare.html` | Same; defanged | Moderate; vendor-reported | Adobe-themed landing page in supplied ZeroBEC transcription. | Role: phishing landing page. Reported 2026-12-22; no live availability validation. Prefer full path. |
| Domain | `av[.]f1maimigp[.]com` | Same; defanged | Moderate; vendor-reported | Script fallback destination reported by ZeroBEC. | Role: fallback infrastructure, not the observed sign-in hostname. Reported 2026-12-22; no live availability validation. |
| Domain | `98oiukjq[.]f1maimigp[.]com` | Same; defanged | Moderate; vendor-reported | Actual sign-in lookalike reported by ZeroBEC. | Role: phishing sign-in host. Reported 2026-12-22; no live availability validation. |
| IPv4 | `94[.]154[.]32[.]198` | Same; defanged | Moderate; vendor-reported | Second-account sign-in and v3.5.9 panel address reported by ZeroBEC. | Role: sign-in/panel infrastructure; panel port `8443` reported. Reported 2026-12-22; no live availability validation. |
| SHA-256 | `5d458ce6c1bb54d4fea00641225726a680273d578e561d6cf1f5d14a04bfb0ca` | Same | Moderate; vendor-reported | Email hash in supplied ZeroBEC IOC-table transcription. | Role: exact email artifact, not kit binary. Reported 2026-12-22; file not independently verified. |
| SHA-256 | `20b0b0c3e13f6807414372286e662b5fc0f72a222d182f0c514f54f30c457f53` | Same | Moderate; vendor-reported | PDF hash in supplied ZeroBEC IOC-table transcription. | Role: exact PDF artifact, not kit binary. Reported 2026-12-22; file not independently verified. |
| SHA-256 | `4795cd1745272f428b342210562532a9a6e46b61fbeea5cfb4d7731677f43171` | Same | Moderate; vendor-reported | Calendar hash in supplied ZeroBEC IOC-table transcription. | Role: exact calendar artifact, not kit binary. Reported 2026-12-22; file not independently verified. |

Uncertain Artifacts:

* `94[.]154[.]32[.]108` — related-panel IP lead; ZeroBEC-reported, uncorroborated; reported 2026-12-22, not live-checked. 
* `31[.]57[.]219[.]136` — related-panel IP lead; ZeroBEC-reported, uncorroborated; reported 2026-12-22, not live-checked. 
* `217[.]217[.]97[.]251` — related-panel IP lead; ZeroBEC-reported, uncorroborated; reported 2026-12-22, not live-checked. 
* `37[.]120[.]247[.]238` — related-panel IP lead; ZeroBEC-reported, uncorroborated; reported 2026-12-22, not live-checked. 
* `31[.]57[.]38[.]101` — related-panel IP lead; ZeroBEC-reported, uncorroborated; reported 2026-12-22, not live-checked. 
* `104[.]239[.]66[.]6` — related-panel IP lead; ZeroBEC-reported, uncorroborated; reported 2026-12-22, not live-checked. 
* `idxaccesauthenskjdf23409872314[.]dpdns[.]org` — certificate-CN lead, not confirmed campaign domain; reported 2026-12-22, uncorroborated and not live-checked. 
* `authuserdjry7832365971j2ycloud365[.]com` — certificate-CN lead, not confirmed campaign domain; reported 2026-12-22, uncorroborated and not live-checked. 
* `viewmylogs[.]vip` — certificate-CN lead, not confirmed campaign domain; reported 2026-12-22, uncorroborated and not live-checked. 
* `dem0npanelauth754u5gt87f8yh4u5[.]dpdns[.]org` — certificate-CN lead, not confirmed campaign domain; reported 2026-12-22, uncorroborated and not live-checked. 
* `viewmylogs[.]top` — certificate-CN lead, not confirmed campaign domain; reported 2026-12-22, uncorroborated and not live-checked. 

Extraction Notes:

* Evidence is the supplied ZeroBEC transcription; “confirmed” means explicitly campaign-associated in that source, not independently validated. Publication-date verification was supplied by the caller; research cutoff is 2026-12-26.
* Network defanging is preserved for display; hashes are unchanged. No duplicates within IOC types.
* No CN–IP relationships or per-IP countries inferred. The single-account French-IP observation does not support broader geographic attribution.
* `office_poll.php`, `secureshare.js`, `verify.html`, `secureshare_active_sid`, and `secureshare_client_` are non-unique behavioral context, excluded from IOC counts; the separate DocuSign/JIVS flow also uses `office_poll.php`.
* No NovaTokens, Jugged, DEBULL, or GraphSpy indicators imported. No infrastructure interaction, downloads, sample submissions, or credential interaction performed.
* Required skill file was unavailable at the attempted local paths; extraction followed the supplied workflow constraints.

**Provenance clarification:** The final bullet records an extraction subagent's execution limitation, not an unresolved source-value check by the parent. Source comparison was subsequently performed by the parent; independent sample and live-infrastructure validation were not. Related IPs and certificate common names remain separate leads without inferred pairings.

## MITRE ATT&CK Mapping

The supplied mapping below preserves the evidence distinction between delivered phishing links, a required interaction path, and unproven authentication interception. It is not a detection-coverage assessment.

### MITRE Mapping Result

Summary: Confidence is high for link-based phishing and moderate for user execution; the evidence supports tactics plus techniques, with AiTM credential access remaining tentative.

Tactics:

| ATT&CK ID | Tactic | Confidence | Rationale |
| --- | --- | --- | --- |
| TA0001 | Initial Access | High | Campaign email delivered links through PDF and calendar attachments leading toward a Microsoft 365 impersonation flow. |
| TA0002 | Execution | Moderate | The flow depends on users opening embedded links; attachment execution is not demonstrated. |
| TA0006 | Credential Access | Low—tentative | Vendor-classified AiTM phishing suggests an authentication-interception objective, but interception or session capture was not directly demonstrated. |

Techniques:

| ATT&CK ID | Technique | Confidence | Evidence | Notes |
| --- | --- | --- | --- | --- |
| T1566.002 | Phishing: Spearphishing Link | High | The December 11 email’s funding-agreement PDF and payment-reminder calendar invitation carried links to the same document URL. | Attachments were link carriers; this does not establish malicious attachment execution. |
| T1204.001 | User Execution: Malicious Link | Moderate | Embedded document and meeting links initiate the fake Adobe verification and Microsoft 365 lookalike sequence. | Link interaction is required by the described flow; a specific victim click is not independently documented. |
| T1557 | Adversary-in-the-Middle | Low—tentative | Vendor classification identifies an AiTM kit capable of takeover despite MFA; closely timed sign-ins and panel-host correlation provide circumstantial support. | No interception trace or reverse-proxy protocol detail establishes the mechanism. No sub-technique is supported. |

Assumptions And Gaps:

* ZeroBEC published the primary research on December 22, 2026. The Hacker News published secondary reporting the same day; it relies on ZeroBEC and is not independent corroboration.
* **T1539 — Steal Web Session Cookie:** excluded from mapped techniques; no cookie capture, cookie name, or extraction evidence. It remains an investigative hypothesis, not an observed behavior.
* **T1550.004 — Use Alternate Authentication Material: Web Session Cookie:** excluded; no cookie or token replay trace.
* **T1078.004 — Valid Accounts: Cloud Accounts:** excluded; closely timed same-account sign-ins do not establish adversarial use of a valid cloud account.
* The calendar reminder could re-expose the link on December 13 only if the client honors its alarm. Neither reminder delivery nor additional execution is confirmed.
* Local code generation, verification, browser-record storage, and redirection do not themselves demonstrate credential or session theft. ZeroBEC’s nine-character description takes precedence over The Hacker News’s nine-digit wording.
* No subsequent mailbox theft, mailbox rules, BEC, OAuth device grant, comparison-kit lineage, or AI-specific attack behavior is demonstrated; no corresponding mapping is warranted.
* Actor, distribution model, price, victim sectors, and geographies remain unknown.
* Mapping uses only supplied evidence through the requested December 26, 2026 cutoff. Official ATT&CK validation was unavailable through the exposed tools; the required mapper skill file could not be accessed at the attempted paths.

**Parent verification and mapping caveat:** The final bullet describes the mapper subagent's tooling limitation. The parent independently checked the official names/IDs for T1566.002, T1204.001, T1557, T1539, T1550.004, and T1078.004 against MITRE's pages. This validates taxonomy, not attack execution. T1557 is a broad, network-oriented entry whose listed platforms include Linux, Network, Windows, and macOS; vendor use of “AiTM” alone is insufficient to establish a concrete kit-specific implementation of that technique. Retain T1557 as tentative and do not promote the excluded session-cookie or valid-account techniques without supporting telemetry.

**Confidence reconciliation:** The diagram's high confidence for the link-opening node describes the source-supported interaction path. The mapper's moderate confidence is the appropriate assessment for actual user execution because no specific victim click is independently established. Neither label converts the researcher trace into victim telemetry.

## Attack Flow

This embedded Mermaid is the only visualization artifact. It separates the email/browser path from an inferred authentication transition and a noncausal panel association; no image, external diagram, or Attack Flow STIX file is included.

### Attack Flow Result

Summary: ATT&CK flow of the Demon Cookies lure, browser challenge, and reported Microsoft 365 sign-ins through 2026-12-26; inline Mermaid only, with high confidence in source-described behavior but low confidence in inferred session theft/reuse.

Artifacts:

| Artifact | Workspace-Relative Path | Validation |
| --- | --- | --- |
| Inline Mermaid | None (embedded only) | Node/edge consistency and syntax reviewed; not rendered |

```mermaid
flowchart TD
    A["A · Dec 11 email<br/>Funding PDF and payment invitation<br/>T1566.002"]:::action
    B{"B · Calendar honors<br/>-PT15M reminder on Dec 13?"}:::condition
    C["C · Open PDF link or Join meeting<br/>Same noacss[.]pk /esign destination<br/>T1204.001"]:::action
    D["D · Same-host secureshare.html<br/>Adobe Sign impersonation<br/>Arbitrary email accepted"]:::action
    E["E · office_poll.php POST fails<br/>Browser generates nine-character code<br/>Stores local challenge record"]:::action
    F["F · verify.html checks unexpired code<br/>Local status becomes verified<br/>postMessage notifies opener"]:::action
    G["G · Redirect to M365 lookalike<br/>98oiukjq[.]f1maimigp[.]com<br/>Browser trace"]:::action
    H["H · INFERRED session theft/reuse<br/>Mechanism not demonstrated"]:::gap
    I["I · Vendor-observed sign-in evidence<br/>Two near-sequential same-account sign-ins<br/>Second: 94[.]154[.]32[.]198"]:::impact
    J["J · Panel hosted at second sign-in IP<br/>Port 8443 · DEMON Cookies Panel<br/>Infrastructure association only"]:::asset

    A -->|"PDF or Join link, if opened"| C
    A --> B
    B -->|"Yes: link resurfaced; if opened"| C
    C -->|"Source browser trace"| D
    D --> E
    E -->|"Matching, unexpired code submitted"| F
    F -->|"Document challenge only"| G
    G -.->|"Possible unobserved transition"| H
    H -.->|"Possible explanation, not proof"| I
    I -.->|"Shared IP; no causal or exfiltration proof"| J

    classDef action fill:#dceeff,stroke:#245a8d,color:#102a43
    classDef condition fill:#fff3bf,stroke:#8a6d1d,color:#3d310d
    classDef asset fill:#e7f5e9,stroke:#2f6b3c,color:#183c20
    classDef impact fill:#ffe3e3,stroke:#9b2c2c,color:#4a1717
    classDef gap fill:#f1f3f5,stroke:#5c6770,color:#343a40,stroke-dasharray:5 5
```

Solid edges represent source-supported behavior or explicitly conditional paths; dashed edges represent inference or noncausal association.

Node Mapping:

| Node | Phase | Behavior | Framework | Mapping | Confidence | Evidence | Notes |
| --- | --- | --- | --- | --- | --- | --- | --- |
| A | Initial access | Deliver linked funding PDF and payment invitation | ATT&CK | T1566.002 — Spearphishing Link | High | ZeroBEC: inbox/calendar lure, Dec 11 | Body: “e-Sign Delivered” |
| B | Re-engagement | Resurface invitation link through calendar reminder | Unmapped | — | High | ZeroBEC: VALARM −PT15M, Dec 13 | Conditional on calendar honoring reminder |
| C | User interaction | Open either lure link | ATT&CK | T1204.001 — Malicious Link | High | ZeroBEC: both links share destination | Supported interaction path; actual victim click not established |
| D | Impersonation | Present Adobe Sign lookalike accepting arbitrary email | Unmapped | — | High | ZeroBEC: secureshare.js browser trace | Same-host `/esign/secureshare.html` |
| E | Local challenge | Generate code after failed POST and store state | Unmapped | — | High | ZeroBEC: error handler and storage inspection | `secureshare_active_sid` → `secureshare_client_` record; sessionStorage/localStorage routine |
| F | Challenge gate | Compare unexpired code and notify opener | Unmapped | — | High | ZeroBEC: verify.html and postMessage | “Verified” means fake document challenge only |
| G | Identity lure | Redirect browser to Microsoft 365 lookalike | Unmapped | — | High | ZeroBEC: actual browser destination | Configured fallback: `av[.]f1maimigp[.]com`; not actual observed destination |
| H | Unobserved transition | Potentially steal/reuse authenticated session | Unmapped | — | Low | ZeroBEC: vendor AiTM classification | Generic inference; technique IDs omitted |
| I | Authentication evidence | Report two near-sequential sign-ins for one account | Unmapped | — | High | ZeroBEC: sign-in evidence | Does not independently prove cookie replay |
| J | Infrastructure context | Associate second sign-in IP with branded panel | Unmapped | — | High | ZeroBEC: panel inspection | “DEMON COOKIES // ACCESS”; “DEMON v3.5.9 – Cookies Panel”; Flask/Werkzeug; not proven exfiltration sink |

Assumptions And Gaps:

* Browser tracing is researcher-observed behavior, not a complete victim execution timeline; calendar reminder delivery remains conditional.
* Raw cookie capture/replay, victim MFA method, upstream proxy trace, and precise sign-in-to-browser chronology are unavailable. Panel IP correlation does not establish causation.
* No downstream BEC or mailbox manipulation is observed.
* The Hacker News depends on ZeroBEC and says “nine-digit”; ZeroBEC’s primary evidence supports **nine-character**. No device-code authentication flow is established.

Validation Notes:

* Source traceability: Checked against ZeroBEC and The Hacker News (both published 2026-12-22 per supplied context); The Hacker News is not independent corroboration.
* Framework verification: T1566.002 and T1204.001 names/IDs checked against authoritative MITRE ATT&CK pages; other nodes explicitly unmapped.
* Image rendering: Not requested.
* Mermaid rendering: Syntax and canonical node/edge inventory reviewed; not rendered.
* Attack Flow STIX: Not requested.
* Builder import: Not attempted.

**Reading the diagram:** Node B's confidence concerns the observed alarm configuration, not confirmed delivery. Nodes E–F describe the failed-POST fallback branch, not every possible successful-server-response path. The dotted G–H–I sequence deliberately does not reconstruct theft or replay, and I–J is an IP association only. The supplied diagram review was a syntax/inventory review, not rendering or runtime validation.

## Assessment And Gaps

### Targeting, distribution, and scale evidence matrix

| Dimension | Evidence available in reviewed sources | Supported assessment and remaining gap |
| --- | --- | --- |
| Intended identity target | Microsoft 365 sign-in impersonation follows an Adobe-themed document lure. | Microsoft 365 account access is the reported objective; subsequent data access is not demonstrated. |
| Delivery channel | December 11 email with a funding PDF and payment calendar invitation; repeated links in MIME parts and ICS. | Email and calendar exposure are supported for the described campaign; broad acquisition/distribution channels are unknown. |
| Reminder persistence | December 13 meeting and `-PT15M` alarm configuration. | Potential client-dependent resurfacing, not proven notification, execution, or durable persistence in every client. |
| Victim sectors | Funding/payment lure wording; no demonstrated victim-sector list. | Financial-themed social engineering does not establish targeting of the financial-services sector. |
| Victim geography | No demonstrated country list for victims. | Panel geolocation cannot supply missing victim geography. |
| Infrastructure distribution | Seven panel IPs geolocated across seven named countries; only the French IP linked to the described account logs. | Infrastructure footprint only; no inferred per-lead country or CN–IP pairing. |
| Incident/account scope | One described campaign and sign-in evidence for one account. | Not a confirmed lower-bound victim count; malicious use, complete chronology, and outcomes remain unresolved. |
| Organizations and access | No organization total or disclosed data-access scope in reviewed coverage. | Neither breadth of compromise nor mailbox/document theft can be quantified. |
| Commercial model | Branded access panel and version string, without located price, seller, sales channel, Telegram handle, or subscription evidence. | Operator branding does not establish a PhaaS subscription model, customer count, or validated seller capabilities/success claims. |
| Attribution/development | DEBULL code overlap and a leftover design brief; no actor attribution. | Reuse and possible AI assistance remain hypotheses; no operator identity or nationality established. |
| Financial impact/success | No disclosed losses or success percentage. | A payment lure is not confirmed payment diversion or BEC. |
| Containment | Vendor reports blocking the lure while also discussing account sign-ins. | Exact timing and effectiveness remain uncertain; no claim of universally prevented compromise. |
| Independent corroboration | The Hacker News and CSO depend on ZeroBEC; CSO adds expert defensive commentary. | Commentary is useful context, not independent sample analysis or incident confirmation. |
| Excluded scale statistics | NovaTokens/Jugged numbers in The Hacker News and the historical Microsoft 2022 organization count in Microsoft's 2022 investigation concern other activity. | None may be used to estimate Demon Cookies reach, price, or success. |

### Generic AiTM explanation, separated from kit-specific proof

Microsoft's 2022 investigation explains a generic AiTM pattern: an intermediary phishing proxy relays authentication between the browser and the legitimate identity site over separate TLS sessions, obtains credentials and an authenticated session cookie, and reuses the cookie to access the account despite some MFA protections. This is background consistent with ZeroBEC's classification, not a reconstructed Demon Cookies proxy implementation. The 2022 campaign's scale and downstream financial fraud are not evidence about Demon Cookies.

The reviewed evidence identifies no MFA CVE, universal MFA bypass, or demonstrated universal passkey bypass. Phishing-resistant authentication must be distinguished from ordinary push approval and from “passwordless” as a general label. Microsoft authentication strengths can require phishing-resistant methods such as FIDO2 security keys/passkeys, Windows Hello/platform credentials, and multifactor certificate-based authentication. Conditional Access requires the relevant Entra ID P1 licensing; deployment and coverage must be checked in the tenant.

### Detection guidance: priorities and prerequisites

The following are recommended investigative approaches, not generated queries, executed hunts, tested detections, thresholds, or demonstrated coverage.

1. **Inspect all delivery representations.** Decode relevant MIME parts, inspect PDF link annotations, and unfold iCalendar continuation lines before extracting `DESCRIPTION`, `URL`, and `CONFERENCE`. Include the invitation and resulting calendar entries, not only the email body. Look for reappearance of the same URL across document and calendar containers. E-sign wording, payment reminders, and alarms are common legitimate features and need contextual corroboration rather than standalone alerting.
2. **Use exact historical indicators first.** Sweep available historical tenant evidence for the two full lure paths, observed sign-in hostname, configured fallback hostname, and account-linked IP. The hashes identify exact reported email/PDF/calendar artifacts, not a kit binary or every variant; email serialization and encoding can affect exact-file matching. Related-panel IPs and certificate common names should trigger scoped investigation with independent telemetry, not assumed CN–IP associations or automatic whole-domain blocking.
3. **Review browser/proxy evidence where available.** Investigate lookalike identity pages, the supplied redirect chain, and relevant sibling hosts. `secureshare.js`, `office_poll.php`, and `verify.html` are non-unique context. TLS and available logging can limit visibility into full paths; browser telemetry must not be assumed. Evaluate host-level blocks for shared-hosting and address-reassignment false positives rather than equating a historical indicator with current ownership or current maliciousness.
4. **Assess authentication anomalies against a baseline.** Review near-sequential same-account sign-ins from unexpected IP/device/application contexts, including interactive and noninteractive activity. VPN, NAT, and legitimate travel can produce anomalies, so timing or IP difference alone is not proof of takeover. Build a precise account/browser/sign-in chronology if the necessary telemetry exists; the published Demon Cookies evidence does not provide it.
5. **Correlate Graph requests with token/sign-in identifiers.** Microsoft's guidance identifies Graph `SignInActivityId` and Entra `UniqueTokenIdentifier` for correlation. User-plus-time matching alone can misassign activity near successive sign-ins. Include interactive and noninteractive sign-ins, and recognize that some Microsoft-application activity may lack a match; an unmatched request is not proof of absent activity. Graph activity-log collection requires P1/P2 and Azure diagnostic configuration, with destination, cost, licensing, and retention prerequisites reviewed before treating missing records as negative evidence. This is documentation-based prose, not a claim that those logs or columns were validated in a particular tenant.
6. **Investigate mailbox and identity persistence as hypotheses.** Review unexpected sent/deleted messages, message access, inbox rules including hidden rules, forwarding, unfamiliar authentication methods/devices, app consents, and role changes under the compromised-account playbook. These are general response checks; no Demon Cookies mailbox-rule creation, OAuth consent abuse, mailbox theft, or BEC is demonstrated by the supplied research.
7. **Harden authentication with tested policy composition.** Require phishing-resistant authentication strength and consider managed/compliant-device and risk conditions in an intentionally tested policy design. Where both controls are intended, require both rather than an “either/or” grant that permits a weaker alternative. Pilot coverage, exclusions, user recovery, licensing, and operational impact; do not promise universal protection or infer tenant readiness from generic product documentation.

### Ordered remediation guidance

These steps are recommendations for an affected organization, not actions performed during this research.

1. **Preserve evidence securely.** Retain relevant mail/calendar content, sign-in and application logs, and the available chronology in restricted storage, minimizing unnecessary personal data. Preserve enough evidence to distinguish the vendor's researcher trace from actual tenant activity and to resolve containment timing.
2. **Remove mail and check calendar surfaces.** Apply the organization's malicious-message remediation workflow and verify associated invite-generated events across calendar surfaces. Microsoft describes Hard Delete removal of associated invitation-generated calendar events, but manually imported `.ics` files are not covered and a resend can restore an event. Check manual imports and re-delivery; do not assume deleting the original message guarantees a complete calendar purge in every tenant/client.
3. **Contain a credibly compromised account.** Temporarily disable/block the affected user as appropriate to the response playbook, revoke Entra sessions/refresh access, and revoke application-issued sessions through the applicable application controls. Access-token lifetimes and Continuous Access Evaluation behavior can introduce delays; Entra revocation is not a guarantee of immediate universal invalidation of every app session.
4. **Reset and remove persistence through a trusted channel.** Reset the password using a trusted channel, never the potentially affected mailbox. Check/remove unrecognized authentication methods and devices, unauthorized app consents and roles, hidden inbox rules, and forwarding. Review sent/deleted messages and available message-access evidence for misuse.
5. **Scope exposure and payment risk.** Sweep related recipients and available historical telemetry using the reported artifacts and behavior. Notify finance and affected counterparties when actual payment fraud or exposure is supported, and independently verify requested payment changes through trusted contacts. A funding/payment lure alone does not demonstrate money movement or justify asserting BEC occurred.
6. **Restore after cleanup and monitor.** Restore account access only after the response team's cleanup/policy criteria are met, and monitor for follow-on authentication or mailbox activity. No endpoint compromise is demonstrated here; clicking a link alone does not support mandatory reimaging as a campaign-specific requirement.

## Sources

All sources below were retrieved by the parent on the requested research date, **2026-12-26**. Publication/update dates are source metadata supplied by that research; MITRE pages have no publication/update date established here. Quality labels describe their role in this report, not a guarantee of accuracy.

- **ZeroBEC — “Inside Demon Cookies, a New Microsoft 365 AiTM Phishing Kit.”** URL: <https://zerobec.com/blog/demon-cookies-microsoft-365-aitm-phishing-kit>. Published/modified: 2026-12-22, checked in visible text and raw HTML. **Quality:** Primary vendor investigation; source of campaign artifacts, browser/code observations, sign-in/panel association, naming, and infrastructure leads. Not independently reproduced.
- **The Hacker News — Ravie Lakshmanan, “New Demon Cookies Phishing Kit Enables …”** URL: <https://thehackernews.com/2026/12/new-demon-cookies-phishing-kit-enables.html>. Published: 2026-12-22. **Quality:** Secondary reporting dependent on ZeroBEC, not independent sample/incident corroboration. Its nine-digit wording is subordinated to ZeroBEC's nine-character evidence; adjacent NovaTokens/Jugged statistics are excluded.
- **CSO — Prasanth Aby Thomas, “Demon Cookies AiTM campaign exploits calendar invites to keep Microsoft 365 phishing links alive.”** URL: <https://www.csoonline.com/article/4264772/demon-cookies-aitm-campaign-exploits-calendar-invites-to-keep-microsoft-365-phishing-links-alive.html>. Published: 2026-12-23. **Quality:** Secondary reporting based on ZeroBEC with expert defensive commentary; no independent organization-total or data-access evidence disclosed.
- **Microsoft Security Blog — “From cookie theft to BEC: Attackers use AiTM phishing sites as entry point to further financial fraud.”** URL: <https://www.microsoft.com/en-us/security/blog/2022/07/12/from-cookie-theft-to-bec-attackers-use-aitm-phishing-sites-as-entry-point-to-further-financial-fraud/>. Published: 2022-07-12. **Quality:** Primary Microsoft investigation and authoritative generic AiTM explanation; separate historical activity, not Demon Cookies scale or mechanism verification.
- **Microsoft Learn — “Overview: Conditional Access authentication strengths.”** URL: <https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-strengths>. Updated: 2026-06-26. **Quality:** Official product documentation for authentication strengths, phishing-resistant methods, and licensing; not a tenant-specific implementation test.
- **Microsoft Learn — “Microsoft Graph activity logs overview.”** URL: <https://learn.microsoft.com/en-us/graph/microsoft-graph-activity-logs-overview>. Updated: 2026-11-25. **Quality:** Official collection/correlation guidance and prerequisites; not evidence that a particular tenant has complete logs.
- **Microsoft Learn — “Responding to a compromised email account.”** URL: <https://learn.microsoft.com/en-us/defender-office-365/responding-to-a-compromised-email-account>. Updated: 2026-12-05. **Quality:** Official response guidance for account containment and persistence checks; not observed Demon Cookies post-compromise behavior.
- **Microsoft Learn — “Revoke user access in an emergency in Microsoft Entra ID.”** URL: <https://learn.microsoft.com/en-us/entra/identity/users/users-revoke-access>. Updated: 2026-06-19. **Quality:** Official revocation guidance and limitations, including application-issued sessions and token/CAE timing.
- **Microsoft Tech Community — “Strengthening calendar security through enhanced remediation.”** URL: <https://techcommunity.microsoft.com/blog/microsoftthreatprotectionblog/strengthening-calendar-security-through-enhanced-remediation/4456876>. Date: November 2025; visible date 2025-11-24 differs from footer “Published” 2025-11-21. **Quality:** Official product guidance on associated calendar-event remediation, manual ICS exclusions, and resend risk; verify actual tenant behavior rather than assuming complete purge.
- **IETF RFC 5545 — “Internet Calendaring and Scheduling Core Object Specification (iCalendar).”** URL: <https://www.rfc-editor.org/rfc/rfc5545.html>. Published: September 2009. **Quality:** Authoritative format standard, particularly section 3.1 line unfolding; no campaign attribution.
- **MITRE ATT&CK — T1566.002, “Spearphishing Link.”** URL: <https://attack.mitre.org/techniques/T1566/002/>. Date: publication/update not established; retrieved 2026-12-26. **Quality:** Official taxonomy definition, not proof of campaign execution.
- **MITRE ATT&CK — T1204.001, “Malicious Link.”** URL: <https://attack.mitre.org/techniques/T1204/001/>. Date: publication/update not established; retrieved 2026-12-26. **Quality:** Official taxonomy definition; victim interaction remains unverified here.
- **MITRE ATT&CK — T1557, “Adversary-in-the-Middle.”** URL: <https://attack.mitre.org/techniques/T1557/>. Date: publication/update not established; retrieved 2026-12-26. **Quality:** Official broad/network-oriented taxonomy definition; tentative kit mapping only.
- **MITRE ATT&CK — T1539, “Steal Web Session Cookie.”** URL: <https://attack.mitre.org/techniques/T1539/>. Date: publication/update not established; retrieved 2026-12-26. **Quality:** Official definition for an excluded investigative hypothesis; no observed capture evidence.
- **MITRE ATT&CK — T1550.004, “Web Session Cookie.”** URL: <https://attack.mitre.org/techniques/T1550/004/>. Date: publication/update not established; retrieved 2026-12-26. **Quality:** Official definition under Use Alternate Authentication Material; excluded because no replay trace is supplied.
- **MITRE ATT&CK — T1078.004, “Cloud Accounts.”** URL: <https://attack.mitre.org/techniques/T1078/004/>. Date: publication/update not established; retrieved 2026-12-26. **Quality:** Official definition under Valid Accounts; excluded because adversarial account use is not established.

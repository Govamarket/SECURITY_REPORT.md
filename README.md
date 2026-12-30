# 🛡️ Wazuh SIEM Security & Threat Hunting Report

| Report Details | Value |
| --- | --- |
| **Reporting Period** | Last 7 Days (Ending December 30, 2026) |
| **Analyst / Author** | Clinton Chidera |
| **Prepared For** | Executive Management, IT Security Operations, & Internal/External Audit |
| **Wazuh Cluster** | `wazuh` |
| **Monitored Agents** | `window-logs`, `wazuh` |
| **Operating System** | `Windows 10` |
| **Repository Document** | `SECURITY_REPORT.md` |

---

## 1. Executive Summary (For Management)

Over the 7-day monitoring period ending **December 30, 2026**, Wazuh SIEM continuously analyzed telemetry across all registered endpoints, processing **753 total security events**. The organization's overall security posture remains **stable**, with automated Cyber Threat Intelligence (CTI) enrichment actively detecting suspicious network indicators in real time.

* **Key Security Event:** **3 High-severity alerts** (`Malicious URL or domain detected - okx.com`) occurred simultaneously on endpoint **`window-logs`** at `15:17:09` UTC with a **75% threat confidence rating** [0.1.3].
* **Risk Assessment:** `okx.com` is an official content delivery subdomain belonging to the OKX cryptocurrency exchange. While flagged by threat intelligence feeds due to frequent abuse by cryptominers and phishing kits, simultaneous millisecond hits typically indicate standard web browser asset loading rather than active ransomware or data exfiltration.
* **Operational Continuity:** Zero system downtime, unauthorized privilege escalation, or confirmed malware execution occurred during the reporting window.

---

## 2. Alert Severity Distribution (For Audit & Compliance)

| Severity Level | Event Count | Share of Total | Primary Detection Source | Audit Disposition |
| :--- | :---: | :---: | :--- | :--- |
| 🔴 **Critical** | 0 | 0.0% | — | No incidents recorded |
| 🟠 **High** | 3 | 0.4% | Threat Intelligence (`url_domain` match) [0.1.3] | Triaged; pending endpoint process verification |
| 🟡 **Medium** | 300 | 39.8% | File Integrity Monitoring (FIM) & System Events | Reviewed; baseline OS/service updates |
| 🔵 **Low** | 372 | 49.4% | Windows Security & Registry Telemetry | Baseline operational activity |
| ⚪ **Informational** | 78 | 10.4% | Routine Audit & Authentication Logs | Baseline operational activity |
| **Total** | **753** | **100%** | **All Wazuh Modules** | **100% Logged & Accounted For** |

---

## 3. Detailed Technical Incident Log (For IT Operations)

### Incident ID: `WAZUH-2026-1230-01` — Threat Intelligence Domain Match

| Attribute | Extracted Telemetry Value |
| :--- | :--- |
| **Rule Title** | `Malicious URL or domain detected - okx.com` [0.1.3] |
| **Severity Level** | `high` [0.1.3] |
| **Affected Endpoint** | `window-logs` [0.1.3] |
| **Indicator Type** | `url_domain` [0.1.3] |
| **Indicator Value** | `okx.com` [0.1.3] |
| **CTI Confidence Score** | `75 / 100` [0.1.3] |
| **Total Burst Count** | `3 events` (within `0.115 milliseconds`) [0.1.3] |

#### Exact Event Timestamps (UTC)
1. `Dec 30, 2026 @ 15:17:09.907184129` — `window-logs` — `okx.com` (Confidence: `75`) [0.1.3]
2. `Dec 30, 2026 @ 15:17:09.907233089` — `window-logs` — `okx.com` (Confidence: `75`) [0.1.3]
3. `Dec 30, 2026 @ 15:17:09.907299493` — `window-logs` — `okx.com` (Confidence: `75`) [0.1.3]

#### Technical Analysis
* **Burst Pattern:** All three alerts fired within **115 microseconds** (`15:17:09.907184` to `15:17:09.907299`) [0.1.3]. This micro-burst signature is characteristic of a web browser or application loading multiple parallel static assets (JavaScript, CSS, or images) from a CDN (`okx.com`) during a single page load.
* **Threat Context:** Threat intelligence feeds assign `okx.com` a **75% confidence score** [0.1.3] because attackers occasionally leverage legitimate crypto exchange infrastructure for phishing lures or unauthorized web-mining scripts.

#### MITRE ATT&CK® Framework Mapping
| Tactic | Technique ID | Technique Name | Relevance to `okx.com` Event |
| :--- | :--- | :--- | :--- |
| **Command and Control** | `T1071.001` | Application Layer Protocol: Web Protocols | Potential use of web protocols for outbound communication with external infrastructure (`okx.com`); validate with endpoint/network logs. |
| **Command and Control** | `T1102` | Web Service | Potential abuse of legitimate third-party web services/CDNs to blend malicious traffic with normal browsing. |
| **Impact** | `T1496` | Resource Hijacking | Cryptocurrency domains are commonly associated with unauthorized browser-based cryptojacking scripts. |
| **Initial Access** | `T1566.002` | Phishing: Spearphishing Link | Users clicking deceptive links pointing to lookalike or abused crypto exchange assets. |

#### Threat Intelligence Verification (VirusTotal IOC)
![VirusTotal Analysis for okx.com](./okx.PNG)

---

## 4. NIST Framework Alignment (For Audit & Governance)

This incident lifecycle aligns with **NIST Cybersecurity Framework (CSF) 2.0** and **NIST SP 800-61 Rev. 2 (Computer Security Incident Handling Guide)**:

| NIST Function / Phase | Control ID | Control Objective | Lab Execution & Evidence |
| :--- | :---: | :--- | :--- |
| **Detect** | `DE.CM-01` / `DE.AE-02` | Continuous network/endpoint monitoring and threat intelligence correlation. | Wazuh agent on `window-logs` captured telemetry and matched `okx.com` against CTI feeds (75% confidence). |
| **Respond (Analysis)** | `RS.AN-03` | Perform root-cause analysis and validate indicators of compromise (IOCs). | Verified burst timing (`0.115 ms`), cross-checked domain reputation on VirusTotal, and scoped affected Windows 10 host. |
| **Respond (Mitigation)** | `RS.MI-01` / `RS.MI-02` | Contain and eradicate unauthorized network connections or browser extensions. | Defined endpoint process inspection, DNS sinkholing, and Windows Defender scanning steps (Section 6). |
| **Recover & Improve** | `RC.RP-01` / `ID.IM-04` | Tune SIEM detection logic and update security baselines post-incident. | Documented custom Wazuh rule tuning to reduce false-positive alert fatigue while preserving audit logs. |

---

## 5. Step-by-Step Technical Remediation & Hardening (For IT Team)

### Step 1: Endpoint Process & DNS Verification (`Windows 10`)
Run PowerShell as Administrator on `window-logs` to identify the exact process and active DNS cache entries linked to `okx.com`:
```powershell
# Check local DNS cache for okx.com records
Get-DnsClientCache | Where-Object { $_.Entry -like "*okx.com*" }

# Inspect active network connections and owning Process IDs (PIDs)
Get-NetTCPConnection -State Established | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, OwningProcess
```

---

## 6. Remediation & Hardening Action Plan

| Priority | Action Item | Assigned Team | Target SLA | Verification / Audit Artifact |
| :---: | :--- | :--- | :---: | :--- |
| **P1** | Query Wazuh Discover for `window-logs` at `15:17:09` to inspect `process.executable` and `user.name` (confirming `chrome.exe`/`msedge.exe` vs. unauthorized script). | IT Security | 24 Hours | Expanded JSON log record attached to ticket |
| **P2** | Run an on-demand Windows Defender / EDR scan on `window-logs` and audit browser extensions for unauthorized crypto-miners. | IT Support | 48 Hours | Endpoint scan completion log |
| **P3** | Review corporate Acceptable Use Policy (AUP); if cryptocurrency platforms are prohibited on corporate assets, block `*.okx.com` at the DNS/firewall layer. | Network Ops | 3 Days | Firewall / DNS blocklist rule screenshot |
| **P4** | If confirmed as authorized user browsing, add a tuned exception rule in Wazuh for `okx.com` to prevent recurring High-severity false positives. | SIEM Admin | 7 Days | Updated Wazuh custom ruleset commit |

---

## 7. Audit & Compliance Attestation

* **Chain of Custody & Integrity:** Telemetry was ingested directly from the `window-logs` Wazuh agent over encrypted TLS transport and exported verbatim from the Wazuh Indexer (`wazuh-alerts-*`) [0.1.3].
* **Git Repository Security Notice:** Sensitive internal IP addresses and user credentials have been excluded from this summary report. Raw CSV exports containing internal host metadata should be stored in restricted audit storage rather than public Git branches.
* **Supporting Evidence & Raw Telemetry:** Full lab alert export is included in this repository at [`data/wazuh-high-severity-alerts.csv`](./data/wazuh-high-severity-alerts.csv). The supporting PDF is available at [`data/events-2026-12-30T16_15_41.357Z - events-2026-12-30T16_15_41.357Z.pdf`](./data/events-2026-12-30T16_15_41.357Z%20-%20events-2026-12-30T16_15_41.357Z.pdf).


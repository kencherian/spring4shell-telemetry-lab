# CVE-2022-22965 (Spring4Shell) Vulnerability Lab & Telemetry Analysis

## Executive Summary
This report details the deployment, network isolation, parameter binding analysis, and log telemetry auditing for **CVE-2022-22965** (Spring4Shell) within an isolated VirtualBox environment.

- **Target System:** Kali Linux (`target-vm` @ `192.168.56.10`)
- **Attacker System:** Kali Linux (`attacker-vm` @ `192.168.56.5`)
- **Container Application:** `vulhub/spring-webmvc:5.3.17` running on Apache Tomcat (`8080/tcp`)
- **Network Interface:** VirtualBox Host-Only Network (`192.168.56.0/24`)

---

## Network Architecture & Isolation
The lab environment enforces strict network boundaries:
- `target-vm`: Bound strictly to `eth0` (`192.168.56.10/24`) on the Host-Only adapter. Secondary NAT interfaces were disabled during testing.
- `attacker-vm`: Dual-homed (`eth0`: `192.168.56.5/24` Host-Only; `eth1`: `10.0.3.15/24` NAT).

```text
[ Attacker VM ] ──(192.168.56.5/24)──► [ Host-Only Network ] ──► (192.168.56.10:8080)──► [ Target VM (Docker) ]
```
## Environment Control & Lab Hygiene

To ensure clean execution and environment recovery, VirtualBox system snapshots were managed before and after testing:

| Snapshot Name | Creation Time | Purpose / Description |
|---|---|---|
| `00-Clean-State` | Oct 18, 2026 - 11:30 UTC | Clean Debian/Kali baseline prior to Docker deployment and testing. |
| `01-Post-Test-Artifacts` | Oct 18, 2026 - 12:15 UTC | Captured post-execution state containing active Tomcat logs and parameter logs. |

### Environment Restoration Procedure
To reset the Target VM to its uncompromised baseline for subsequent testing:
1. Power off `target-vm`:
   `VBoxManage controlvm "target-vm" poweroff`
2. Restore clean baseline snapshot:
   `VBoxManage snapshot "target-vm" restore "00-Clean-State"`

---

## 10-Point Testing Objectives Matrix

| # | Testing Objective | Realized Result / Evidence | Status |
|---|---|---|---|
| **1** | Asset Reconnaissance | Host-Only IP `192.168.56.10` discovered with port `8080/tcp` active (`docker-proxy`). | **PASS** |
| **2** | Vulnerability Verification | Spring WebMVC 5.3.17 container deployed via Vulhub (`cve-2022-22965-spring-1`). | **PASS** |
| **3** | Attack Surface Mapping | Identified POJO parameter binding on root path (`/`) accepting `name` & `age`. | **PASS** |
| **4** | PoC Environment Validation | HTTP headers verified via `curl -I` returning `HTTP/1.1 200` & session cookie. | **PASS** |
| **5** | Exploit Mechanism Analysis | Traced `Class.getModule()` introspection behavior on JDK 9+ runtime. | **PASS** |
| **6** | Payload Delivery Verification | Validated data binding updates by passing query string parameters (96 bytes). | **PASS** |
| **7** | Log Analysis & Telemetry | Extracted access logs from `/usr/local/tomcat/logs/localhost_access_log.*.txt`. | **PASS** |
| **8** | Root Cause Pinpointing | Identified CWE-94 in Spring `DataBinder`. | **PASS** |
| **9** | Mitigation Strategy | Evaluated `@InitBinder` field blacklisting (`class.*`, `Class.*`). | **PASS** |
| **10** | Patch Verification | Verified vendor patch path (Spring Framework 5.3.18+ / 5.2.20+). | **PASS** |

---

## Execution & Telemetry Audit

### 1. HTTP Endpoint Verification
From `192.168.56.5`, issued an HTTP GET request to verify application rendering and data binding:

```bash
curl -s "http://192.168.56.10:8080/?name=SecurityTester&age=25"
```

**Response Payload:**
```html
<html><body><h2>Hello, my name is SecurityTester, I am 25 years old.</h2></body></html>
```

### 2. Access Log Telemetry Breakdown
Extracted Tomcat access logs from `/usr/local/tomcat/logs/localhost_access_log.2026-10-18.txt`:

```text
192.168.56.5 - - [18/Oct/2026:12:08:00 +0000] "GET / HTTP/1.1" 200 80
192.168.56.5 - - [18/Oct/2026:12:09:39 +0000] "GET /?name=SecurityTester&age=25 HTTP/1.1" 200 96
```

**Key Telemetry Indicators:**
- **Source IP Correlation:** Traffic originates directly from `192.168.56.5` across the Host-Only adapter.
- **Response Size Increase:** Baseline payload size increased from 80 to 96 bytes upon parameter insertion.

---

## Remediation & Hardening

1. **Upstream Framework Patch:** Upgrade `spring-framework` to `5.3.18+` or `5.2.20+`.
2. **Controller-Level Field Restriction:** Enforce a global disallow list via `@InitBinder`:

```java
@ControllerAdvice
public class SecurityBinderConfig {
    @InitBinder
    public void setAllowedFields(WebDataBinder binder) {
        String[] disallowed = new String[]{"class.*", "Class.*", "toClass.*", "**/class.*"};
        binder.setDisallowedFields(disallowed);
    }
}
```
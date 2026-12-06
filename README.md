# Active Directory Threat Detection & SIEM Homelab

A hands-on cybersecurity homelab built to learn how Active Directory (AD) attacks leave traces in Windows logs and how to detect them using **Splunk** and **Sysmon**. 

> **Project Focus:** Understanding the fundamentals of Windows logging, executing basic adversary simulations in a controlled environment, and writing entry-level SPL detection queries mapped to MITRE ATT&CK.

---

## 1. Lab Architecture & Log Pipeline

* **Domain:** `HOMELAB` (`homelab.local`)
* **Network:** Isolated VirtualBox NAT Network (`192.168.10.0/24`)
* **Telemetry Flow:** Windows Security and Sysmon logs are shipped from Windows endpoints to Splunk Enterprise on Ubuntu using the Splunk Universal Forwarder.

| Hostname | Role / OS | IP Address | Purpose & Installed Tools |
| :--- | :--- | :--- | :--- |
| **ADDC01** | Domain Controller (Windows Server) | `192.168.10.7` | Active Directory DS, BadBlood, Sysmon, Splunk Universal Forwarder |
| **TARGET-PC** | Workstation (Windows 10) | `192.168.10.100`  | Sysmon, Splunk Universal Forwarder, Atomic Red Team |
| **Splunk Server** | SIEM (Ubuntu Server) | `192.168.10.10` | Splunk Enterprise (Web UI on port `8000`) |
| **Kali Linux** | Attacker Machine | `192.168.10.250` | Impacket, Hydra, BloodHound CE |

![Lab Network Diagram](/images/homelab_diagram.png)

---

## 2. Lab Scenarios & Detections

### Scenario 1: AD Enumeration & Attack Path Analysis (`BloodHound`)
* **Objective:** Populate a realistic AD environment using BadBlood and visualize how misconfigured permissions can lead from a standard user (`jsmith`) to `Domain Admins`.
* **Findings:** BloodHound identified a path where `jsmith` belongs to nested groups that hold **`GenericAll`** permissions over `ADDC01.HOMELAB.LOCAL`, which had an active `Administrator` session.
* **Key Takeaway:** Excessive ACL permissions (like `GenericAll`) and Tier-0 administrators logging into lower-tier systems create critical privilege escalation paths.

![BloodHound Attack Path](/images/bloodhound1.png)
![BloodHound GenericAll Details](/images/bloodhound2.png)

---

### Scenario 2: Kerberoasting (`MITRE ATT&CK T1558.003`)
* **Objective:** Simulate requesting Kerberos Service Tickets (TGS) for accounts with Service Principal Names (SPNs) and identify the activity in Domain Controller logs.
* **Simulation (Kali Linux):**
  ```bash
  impacket-GetUserSPNs homelab.local/jsmith:'Homelab5' -dc-ip 192.168.10.7 -request
  ```
* **Splunk Detection Query:**
  ```spl
  index=* source="WinEventLog:Security" EventCode=4769 Ticket_Encryption_Type=0x17 Service_Name!="*$"
  | table _time, Account_Name, Service_Name, Client_Address
  ```
* **Query Breakdown (Detection Logic):**
  * `EventCode=4769`: Monitors Kerberos Service Ticket (TGS) requests on the Domain Controller.
  * `Ticket_Encryption_Type=0x17`: Filters for weak **RC4-HMAC** encryption, which tools commonly request for faster offline password cracking.
  * `Service_Name!="*$"`: Excludes normal computer accounts (which always end with `$`) to reduce false positives and highlight user service accounts.

![Impacket GetUserSPNs Output](/images/usersSPN.png)
![Splunk Kerberoasting Detection](/images/splunkSPN.png)

---

### Scenario 3: RDP Brute-Force & Account Compromise (`MITRE ATT&CK T1110.001`)
* **Objective:** Generate failed RDP login attempts against `TARGET-PC` followed by a valid login, then correlate both events in Splunk.
* **Simulation (Kali Linux):**
  ```bash
  hydra -l jsmith -P passwords.txt rdp://192.168.10.100 -s 3389 -V
  ```
* **Splunk Detection Query:**
  ```spl
  index=* source="WinEventLog:Security" (EventCode=4625 OR EventCode=4624) Account_Name="jsmith" Source_Network_Address!="-" Source_Network_Address!="127.0.0.1"
  | eval Status=if(EventCode=4625, "FAILED (4625)", "SUCCESS (4624)")
  | table _time, host, Account_Name, Status, Logon_Type, Source_Network_Address
  | sort _time
  ```
* **Query Breakdown (Detection Logic):**
  * `EventCode=4625 OR EventCode=4624`: Captures both failed (`4625`) and successful (`4624`) authentication events.
  * `Source_Network_Address!="-" Source_Network_Address!="127.0.0.1"`: Filters out local system logons to focus only on remote network connections (`192.168.10.250`).
  * `eval Status=... | sort _time`: Labels each event clearly and sorts them chronologically to show the transition from repeated failures to a successful compromise (`Logon_Type=3` via NLA).

![Hydra RDP Simulation](/images/hydra.png)
![Splunk RDP Correlation](/images/splunk_hydra.png)

---

### Scenario 4: Registry Run Key Persistence (`MITRE ATT&CK T1547.001`)
* **Objective:** Run a safe endpoint persistence test using **Atomic Red Team** on `TARGET-PC`, clean up the artifact, and detect the process execution via Sysmon.
* **Simulation & Cleanup (`TARGET-PC`):**
  ```powershell
  Invoke-AtomicTest T1547.001 -TestNumbers 1
  Invoke-AtomicTest T1547.001 -TestNumbers 1 -Cleanup
  ```
* **Splunk Detection Query:**
  ```spl
  index=* host="TARGET-PC" source="*Sysmon*" "Atomic Red Team"
  | rex "EventID>(?<EventID>\d+)"
  | rex "Image['\"]>(?<Image>[^<]+)"
  | rex "CommandLine['\"]>(?<CommandLine>[^<]+)"
  | where isnotnull(CommandLine)
  | table _time, host, EventID, Image, CommandLine
  ```
* **Query Breakdown (Detection Logic):**
  * `source="*Sysmon*"`: Targets endpoint telemetry generated by Sysmon rather than standard Windows Security logs.
  * `rex ...`: Extracts `EventID`, `Image` (executable path), and `CommandLine` directly from raw XML Sysmon events when automatic field extraction is not configured.
  * `where isnotnull(CommandLine)`: Filters for process creation events (`EventID=1`) to display the exact `reg.exe` command used to add and delete the `CurrentVersion\Run` registry entry.

![Atomic Red Team Execution](/images/atr_T1547.001.png)
![Splunk Sysmon Detection](/images/splunk_T1547.001.png)

---

## 3. What I Learned & Next Steps

* **Log Ingestion & Troubleshooting:** Learned how to configure Sysmon and Splunk Universal Forwarders, verify network connectivity between VMs, and parse raw XML fields using basic regex (`rex`) in Splunk.
* **Core Windows Event IDs:** Gained practical familiarity with tracking authentication (`4624`, `4625`), Kerberos ticket requests (`4769`), and process creation (`Sysmon Event ID 1`).
* **Future Improvements:** Configure permanent search-time field extractions (`props.conf` / `transforms.conf`) for Sysmon XML logs and build scheduled Splunk alerts with threshold conditions.
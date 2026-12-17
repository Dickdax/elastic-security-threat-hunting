# Threat Hunting Case Study: Investigating Suspicious Network Communication Using Elastic Security

**Focus:** Network Threat Hunting | Firewall Log Analysis | Threat Intelligence  
**Tools:** Elastic Security, Fortinet FortiGate, VirusTotal, KQL, ES\|QL  
**Investigation Type:** Intelligence-Driven Threat Hunting  
**Author:** Abiodun Adedeji  
**Status:** Portfolio Case Study (Sanitized)

---

## 1. Project Overview

This project presents a practical threat hunting case study focused on identifying and investigating suspicious outbound network communication using Elastic Security and Fortinet FortiGate firewall logs.

The investigation involved analyzing network traffic, identifying suspicious destinations, reviewing firewall actions, and using threat intelligence to assess potential security risks.

During the investigation, multiple outbound network connections were observed from a monitored device. Some connections were allowed by the firewall, while others were blocked after being classified as malicious URL activity.

Further analysis identified repeated attempts to communicate with suspicious external destinations.

The investigation focused on answering three important questions:

1. What suspicious network activity was occurring?
2. Were the suspicious connections successfully established or blocked?
3. Was there sufficient evidence to confirm that the source device had been compromised?

### Investigation Summary

The investigation identified repeated attempts to communicate with maliciously classified domains.

The firewall successfully blocked the observed malicious URL connection attempts.

However, the available evidence did not establish that the source device was infected or compromised.

> **Security Notice:** This case study has been sanitized for portfolio purposes. Actual IP addresses, domain names, and organizational information have been redacted or excluded from the text and screenshots.

---

## 2. Investigation Objective

The primary objective was to investigate suspicious outbound network communication and determine whether the observed activity represented a potential security threat.

### Specific Objectives

- Identify devices communicating with suspicious external destinations.
- Analyze source and destination network connections.
- Review firewall actions to distinguish allowed and blocked traffic.
- Identify URLs classified as malicious by the firewall.
- Validate suspicious domains using threat intelligence.
- Investigate repeated attempts to access suspicious destinations.
- Determine whether suspicious connections were successfully established.
- Assess whether the available evidence indicated endpoint compromise.
- Identify opportunities to improve threat detection.

### Threat Hunting Hypothesis

> If a device within a monitored network attempts to communicate with malicious external domains, the activity may be visible in firewall logs through suspicious URLs, repeated connection attempts, and firewall actions showing whether the connections were allowed or blocked.

---

## 3. Tools and Data Sources

The following tools supported the investigation.

| Tool | Purpose |
|------|---------|
| Elastic Security | Security monitoring and threat hunting |
| Elastic Discover | Searching and analyzing firewall events |
| Fortinet FortiGate | Firewall traffic monitoring and threat detection |
| VirusTotal | Investigating suspicious domain reputation |
| KQL | Filtering security events |
| ES\|QL | Advanced analysis of security logs |

### Primary Data Source

Fortinet FortiGate firewall logs collected and analyzed through Elastic Security.

### Relevant Log Fields

| Field | Description |
|-------|-------------|
| `@timestamp` | Time the security event occurred |
| `source.ip` | IP address initiating the connection |
| `destination.ip` | Destination IP address |
| `destination.port` | Port used for communication |
| `url.full` | URL associated with the connection |
| `event.action` | Event action or detection classification |
| `event.category` | Category of the security event |
| `event.outcome` | Recorded event outcome |
| `fortinet.firewall.action` | Firewall decision to allow or block traffic |
| `fortinet.firewall.attack` | Firewall threat classification |
| `message` | Additional event information |

These fields helped identify suspicious connections, investigate destinations, and determine how the firewall handled the traffic.

---

## 4. Investigation Methodology

The investigation followed a structured threat hunting process.

### Step 1: Initial Firewall Log Review

I began by reviewing network security events in Elastic Security using the Discover interface.

The objective was to identify suspicious outbound network connections.

### Step 2: Source IP Investigation

After identifying a source device of interest, I filtered the firewall logs to review its communication with external destinations.

I examined:

- Source IP addresses.
- Destination IP addresses.
- Destination ports.
- URLs.
- Firewall actions.
- Event timestamps.

This helped establish the device's visible network communication pattern.

### Step 3: Firewall Action Analysis

I reviewed the firewall action field to determine which connections were allowed and which were blocked.

The investigation identified both permitted connections and connections dropped by the firewall.

Some blocked events were associated with malicious URL classifications.

### Step 4: Suspicious Domain Identification

I examined the URLs associated with blocked connections.

The firewall logs indicated that certain destinations were blocked because they matched malicious URL classifications.

These domains were selected for additional investigation.

The screenshot below shows the Elastic Discover view filtered for malicious URL activity. The first event shows a connection to port 443 with `event.action` and `fortinet.firewall.attack` set to `malicious-url`, a message stating the URL was blocked by the malicious URL list, and a firewall action of `dropped`. The events that follow show allowed (`pass`) HTTP traffic from the same device.

![Elastic Discover showing malicious-rl events and firewall actions] <img width="1208" height="486" alt="images_elastic_discover_malicious_url png" src="https://github.com/user-attachments/assets/5b96ceff-ad65-40be-be6f-cd4838fc2cf8" />


*Figure 1: Elastic Discover view of Fortinet FortiGate firewall logs filtered for `malicious-url` (sensitive values redacted).*

### Step 5: Threat Intelligence Validation

I used VirusTotal to investigate the reputation of a suspicious domain.

The reputation check showed that multiple security vendors had classified the domain as malicious.

Some vendor detections were associated with malware and phishing.

This supported the firewall's classification of the destination as potentially harmful.

The VirusTotal detection tab showed 15 out of 93 security vendors flagging the URL, with detections labeled as malicious, malware, and phishing.

![VirusTotal URL detection results showing vendor classifications] <img width="839" height="442" alt="images_virustotal_url_detection png" src="https://github.com/user-attachments/assets/99f0c238-c2a3-4244-b081-8ee0b903591f" />


*Figure 2: VirusTotal vendor analysis for the suspicious URL (sensitive values redacted).*

### Step 6: Expanded Network Investigation

I continued reviewing firewall events associated with the source device.

Additional blocked connections involving suspicious external destinations were identified.

Some repeated attempts involved the same domain but different destination IP addresses.

This raised concerns about repeated attempts to access potentially harmful destinations.

### Step 7: Investigation Assessment

I compared the firewall observations with the available threat intelligence.

The firewall successfully blocked the observed malicious URL attempts.

However, the available evidence did not confirm successful malicious communication or endpoint compromise.

---

## 5. Key Findings

The following findings were identified during the investigation.

| Finding | Observation | Assessment |
|---------|-------------|------------|
| Multiple outbound connections | A monitored device communicated with several external destinations | Required investigation |
| Allowed connections | Some outbound HTTP connections were permitted | Not confirmed malicious |
| Blocked connections | The firewall dropped connections classified as malicious URL activity | Suspicious activity identified |
| Malicious domain reputation | Threat intelligence identified negative reputation indicators | Supported the firewall classification |
| Repeated connection attempts | Multiple blocked attempts involving suspicious destinations were observed | Required further investigation |
| Multiple suspicious domains | More than one destination was classified as malicious by the firewall | Increased investigation priority |
| Firewall protection | Observed malicious URL attempts were blocked | Security control operated as expected |
| Endpoint compromise | Available evidence did not confirm device compromise | Further investigation required |

### Key Observation

The investigation identified repeated attempts to communicate with suspicious external destinations.

Although the firewall blocked the observed malicious URL connections, further investigation would be required to determine why the source device attempted these connections.

**Important:** A blocked connection to a malicious domain does not automatically mean the source device is infected.

---

## 6. Elastic Security Threat Hunting Queries

The following queries demonstrate techniques for investigating suspicious network communication.

The queries contain no organization-specific IP addresses or malicious domain indicators.

### Query 1: Identify Malicious URL Events

```kql
event.action: "malicious-url"
```

**Purpose:** Identify firewall events classified as malicious URL activity.

### Query 2: Identify Blocked Malicious Connections

```kql
event.action: "malicious-url" and fortinet.firewall.action: "dropped"
```

**Purpose:** Identify malicious URL connection attempts blocked by the firewall.

### Query 3: Investigate Allowed Connections

```kql
fortinet.firewall.action: "pass"
```

**Purpose:** Identify allowed firewall connections for further investigation.

### Query 4: Investigate Blocked Network Connections

```kql
fortinet.firewall.action: "dropped"
```

**Purpose:** Identify connections dropped by the firewall.

### Query 5: Identify Potential IPS Attacks Using ES|QL

```esql
// Purpose: Identify IPS attack names, firewall actions,
// severity levels, and the number of observed events.
// Review high-severity attacks that were not blocked.

FROM logs-fortinet_fortigate.log-*
| WHERE @timestamp >= NOW() - 7 days
| WHERE fortinet.firewall.type == "utm"
    AND fortinet.firewall.subtype == "ips"
| STATS
    events = COUNT(*),
    sources = COUNT_DISTINCT(source.ip),
    targets = COUNT_DISTINCT(destination.ip),
    last_seen = MAX(@timestamp)
  BY
    fortinet.firewall.attack,
    fortinet.firewall.action,
    fortinet.firewall.severity
| SORT events DESC
```

**Purpose:** Summarize IPS detections by attack name, firewall action, and severity.

This query can help identify attacks requiring further investigation, especially high-severity detections that were not blocked.

**Note:** This ES|QL query is included as a reusable hunting example and is not presented as a confirmed executed query from the original investigation.

---

## 7. MITRE ATT&CK Mapping

The following MITRE ATT&CK mapping was considered during the investigation.

| Category | Mapping |
|----------|---------|
| Tactic | Command and Control |
| Technique ID | T1071.001 |
| Technique Name | Application Layer Protocol: Web Protocols |
| Confidence | Possible / Not Confirmed |

### Explanation

The observed activity involved attempts to communicate with suspicious external destinations using web protocols.

Malware can use HTTP or HTTPS communication to contact external infrastructure.

However, HTTP and HTTPS are also widely used for legitimate network communication.

The available firewall logs did not establish that the observed traffic represented command-and-control communication.

Therefore, this mapping was considered a possible investigative lead rather than a confirmed attack technique.

### Reference

[MITRE ATT&CK - T1071.001](https://attack.mitre.org/techniques/T1071/001/)

---

## 8. Investigation Outcome

### Investigation Summary

The threat hunting investigation identified suspicious outbound network communication involving multiple external destinations.

Some connections were allowed by the firewall, while others were blocked after being classified as malicious URL activity.

Threat intelligence analysis supported the suspicious reputation of an investigated domain.

Further analysis revealed repeated attempts involving maliciously classified destinations.

### Confirmed Findings

- Suspicious outbound network activity was observed.
- Multiple external destinations were contacted.
- Some network connections were allowed.
- Malicious URL connection attempts were identified.
- The firewall blocked the observed malicious URL attempts.
- Threat intelligence supported the malicious reputation of an investigated domain.

### Findings Not Confirmed

- Successful malware execution.
- Successful communication with a confirmed malicious destination.
- Command-and-control activity.
- Data exfiltration.
- Endpoint compromise.

### Final Assessment

| Assessment Area | Outcome |
|-----------------|---------|
| Network Activity | Suspicious communication identified |
| Malicious URL Attempts | Identified |
| Firewall Action | Connections blocked |
| Threat Intelligence | Negative reputation indicators identified |
| Endpoint Compromise | Not confirmed |
| Further Investigation | Recommended |

### Conclusion

The investigation demonstrated that the firewall successfully identified and blocked suspicious connection attempts.

However, additional endpoint investigation would be required to determine whether the source device had been compromised.

---

## 9. Lessons Learned

This investigation provided practical experience in analyzing firewall logs and investigating suspicious network communication.

### Technical Lessons

#### 1. Firewall Log Analysis

Improved my ability to use Elastic Security to investigate outbound network connections and interpret firewall events.

#### 2. Threat Intelligence Validation

Used VirusTotal to evaluate the reputation of suspicious domains identified during the investigation.

#### 3. Network Traffic Investigation

Strengthened my understanding of source IP addresses, destination IP addresses, destination ports, and URL-based network activity.

#### 4. Firewall Action Interpretation

Learned to distinguish between allowed and blocked connections and avoid interpreting blocked events as successful malicious communication.

#### 5. Investigation Correlation

Practiced reviewing related firewall events to identify repeated attempts involving suspicious destinations.

#### 6. Evidence-Based Assessment

Reinforced the importance of distinguishing confirmed malicious destination activity from unconfirmed endpoint compromise.

#### 7. Detection Opportunities

Identified opportunities to monitor repeated malicious URL attempts and suspicious outbound connections.

### Recommended Improvements

Future investigations could be strengthened by:

- Correlating firewall events with endpoint security alerts.
- Reviewing historical network connections.
- Investigating repeated attempts to access malicious destinations.
- Checking whether other devices contacted the same suspicious domains.
- Creating detection rules for repeated malicious URL activity.
- Improving visibility into endpoint processes responsible for network connections.

---

## Conclusion

This project demonstrates a practical threat hunting workflow using Elastic Security, Fortinet FortiGate firewall logs, and threat intelligence.

The investigation focused on identifying suspicious outbound communication, analyzing firewall actions, validating suspicious domains, and assessing potential security risks.

The findings demonstrated the importance of combining firewall monitoring with threat intelligence and endpoint investigation.

While suspicious communication attempts were identified and blocked, no confirmed evidence of device compromise was established.

The investigation reinforced the importance of evidence-based threat hunting and careful interpretation of security events.

---

## Disclaimer

This case study is intended for cybersecurity learning and portfolio demonstration.

Sensitive network identifiers, domain names, and organizational information have been removed, redacted, or generalized.

The content demonstrates investigation methodology and does not disclose operational network details.

---

## Author

**Abiodun Adedeji**

SOC Analyst | Threat Hunting | Security Monitoring | Incident Investigation

**Technologies:** Elastic Security, Fortinet FortiGate, KQL, ES\|QL, VirusTotal

---

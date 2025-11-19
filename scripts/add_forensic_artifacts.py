"""
Add detailed forensic artifacts to anomalies showing WHY they were flagged
"""
import asyncio
import asyncpg
import json
from datetime import datetime

async def add_artifacts():
    # Connect to database
    conn = await asyncpg.connect(
        host='localhost',
        port=5432,
        user='anomaly_user',
        password='SecurePass123!',
        database='anomaly_detection'
    )
    
    # Detailed artifacts for each anomaly explaining WHY it was flagged
    artifacts = {
        1: {  # Ransomware encryption pattern
            "threat_indicators": [
                {
                    "type": "File Activity",
                    "severity": "CRITICAL",
                    "evidence": "Mass file encryption detected: 1,247 files modified in 3 minutes",
                    "ioc": "File extensions changed: .docx→.locked, .xlsx→.locked, .pdf→.locked"
                },
                {
                    "type": "Process Behavior",
                    "severity": "CRITICAL", 
                    "evidence": "Suspicious process 'svchost.exe' spawned from user directory",
                    "ioc": "Path: C:\\Users\\Admin\\AppData\\Local\\Temp\\svchost.exe (FAKE)"
                },
                {
                    "type": "Network Communication",
                    "severity": "HIGH",
                    "evidence": "Outbound connection to known ransomware C2 server",
                    "ioc": "IP: 185.220.101.42 | Domain: pay4decrypt[.]onion via TOR"
                },
                {
                    "type": "Registry Modification",
                    "severity": "HIGH",
                    "evidence": "Persistence key added for malicious executable",
                    "ioc": "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\SecurityUpdate"
                },
                {
                    "type": "Behavioral Analysis",
                    "severity": "CRITICAL",
                    "evidence": "Matched signature: Conti Ransomware v3.0",
                    "ioc": "Confidence: 98% | MITRE ATT&CK: T1486 (Data Encrypted for Impact)"
                }
            ],
            "attack_chain": [
                "1. Initial Access: Phishing email with malicious attachment opened 10:23:15",
                "2. Execution: Macro-enabled document executed payload 10:23:47",
                "3. Persistence: Registry key created 10:24:02",
                "4. Defense Evasion: Windows Defender disabled 10:24:15",
                "5. Impact: Mass file encryption started 10:24:30"
            ],
            "mitre_tactics": ["TA0001 (Initial Access)", "TA0002 (Execution)", "TA0003 (Persistence)", "TA0040 (Impact)"],
            "risk_score": 98,
            "confidence": 98
        },
        
        2: {  # Advanced Persistent Threat
            "threat_indicators": [
                {
                    "type": "Network Traffic",
                    "severity": "CRITICAL",
                    "evidence": "DNS tunneling detected: 4,582 abnormal DNS queries in 1 hour",
                    "ioc": "Subdomain pattern: [hex-data].update.microsoft-cdn[.]com (SPOOFED)"
                },
                {
                    "type": "Data Exfiltration",
                    "severity": "CRITICAL",
                    "evidence": "15.7 GB data uploaded via DNS tunnel over 24 hours",
                    "ioc": "Average query size: 240 bytes (normal: 45 bytes)"
                },
                {
                    "type": "Process Analysis",
                    "severity": "HIGH",
                    "evidence": "PowerShell executing base64 encoded commands",
                    "ioc": "Command: powershell.exe -enc JABjAGwAaQBlAG4AdA... (obfuscated)"
                },
                {
                    "type": "Lateral Movement",
                    "severity": "HIGH",
                    "evidence": "Unusual SMB connections to 12 internal endpoints",
                    "ioc": "Using admin$ share from non-IT workstation"
                },
                {
                    "type": "Threat Intelligence",
                    "severity": "CRITICAL",
                    "evidence": "Traffic pattern matches APT29 (Cozy Bear) TTPs",
                    "ioc": "MITRE ATT&CK: T1071.004 (DNS Tunneling), T1048 (Exfiltration)"
                }
            ],
            "attack_chain": [
                "1. Initial Compromise: Spear-phishing targeting HR department (3 days ago)",
                "2. Privilege Escalation: Credential harvesting via Mimikatz (2 days ago)",
                "3. Discovery: Network scanning and AD enumeration (1 day ago)",
                "4. Collection: Sensitive document aggregation (12 hours ago)",
                "5. Exfiltration: DNS tunneling active NOW"
            ],
            "mitre_tactics": ["TA0001 (Initial Access)", "TA0004 (Privilege Escalation)", "TA0007 (Discovery)", "TA0010 (Exfiltration)"],
            "risk_score": 96,
            "confidence": 94
        },
        
        3: {  # Lateral Movement
            "threat_indicators": [
                {
                    "type": "Authentication",
                    "severity": "HIGH",
                    "evidence": "Pass-the-Hash attack detected: NTLM hash reuse across 8 systems",
                    "ioc": "Account: admin_svc | Hash: AAD3B435B51404EE... reused without password"
                },
                {
                    "type": "Network Activity",
                    "severity": "HIGH",
                    "evidence": "Abnormal lateral movement pattern detected",
                    "ioc": "Source: Workstation-042 → Targets: 8 servers in 15 minutes"
                },
                {
                    "type": "Remote Access",
                    "severity": "HIGH",
                    "evidence": "RDP sessions from non-standard source",
                    "ioc": "Marketing dept workstation accessing Finance servers"
                },
                {
                    "type": "Privilege Use",
                    "severity": "CRITICAL",
                    "evidence": "Domain Admin credentials used from compromised endpoint",
                    "ioc": "Account: DA_ADMIN logged in from WKS-042 (unauthorized location)"
                }
            ],
            "attack_chain": [
                "1. Initial Access: Compromised marketing workstation via malicious ad",
                "2. Credential Access: Dumped LSASS memory to harvest credentials",
                "3. Lateral Movement: Used harvested credentials to access File Server",
                "4. Lateral Movement: Moved to Database Server using RDP",
                "5. Active: Currently spreading to additional endpoints"
            ],
            "mitre_tactics": ["TA0008 (Lateral Movement)", "TA0006 (Credential Access)"],
            "risk_score": 89,
            "confidence": 91
        },
        
        4: {  # Privilege Escalation
            "threat_indicators": [
                {
                    "type": "Exploit Activity",
                    "severity": "CRITICAL",
                    "evidence": "Kernel exploit attempt detected (CVE-2023-36874)",
                    "ioc": "Process: exploit.exe targeting win32kbase.sys vulnerability"
                },
                {
                    "type": "Process Elevation",
                    "severity": "CRITICAL",
                    "evidence": "User process elevated to SYSTEM privileges",
                    "ioc": "user_app.exe (TID 4829) → SYSTEM token impersonation"
                },
                {
                    "type": "Token Manipulation",
                    "severity": "HIGH",
                    "evidence": "Access token duplicated from SYSTEM process",
                    "ioc": "MITRE ATT&CK: T1134 (Access Token Manipulation)"
                },
                {
                    "type": "Vulnerability Scan",
                    "severity": "HIGH",
                    "evidence": "System scanned for privilege escalation vectors",
                    "ioc": "Tools detected: WinPEAS, PowerUp.ps1"
                }
            ],
            "attack_chain": [
                "1. Discovery: Enumerated running processes and privileges",
                "2. Vulnerability Scanning: Identified unpatched kernel vulnerability",
                "3. Exploit: Executed CVE-2023-36874 exploit code",
                "4. Privilege Escalation: Gained SYSTEM-level access",
                "5. Persistence: Installing rootkit with elevated privileges"
            ],
            "mitre_tactics": ["TA0004 (Privilege Escalation)", "TA0005 (Defense Evasion)"],
            "risk_score": 94,
            "confidence": 96
        },
        
        5: {  # Command and Control
            "threat_indicators": [
                {
                    "type": "Network Beacon",
                    "severity": "CRITICAL",
                    "evidence": "Regular beacon to external C2 server every 60 seconds",
                    "ioc": "Destination: 45.142.212.61:443 | Pattern: HTTPS heartbeat"
                },
                {
                    "type": "Traffic Analysis",
                    "severity": "HIGH",
                    "evidence": "Encrypted C2 traffic using non-standard SSL certificate",
                    "ioc": "Cert CN: 'GlobalSecureUpdate' (self-signed, issued yesterday)"
                },
                {
                    "type": "Protocol Anomaly",
                    "severity": "HIGH",
                    "evidence": "HTTPS traffic contains encoded commands in headers",
                    "ioc": "Cookie: session=eyJ0eXAi... (base64 encoded payload)"
                },
                {
                    "type": "Threat Intelligence",
                    "severity": "CRITICAL",
                    "evidence": "IP matches known Cobalt Strike C2 infrastructure",
                    "ioc": "Intelligence source: AlienVault OTX, VirusTotal"
                }
            ],
            "attack_chain": [
                "1. Initial Beacon: First contact with C2 server 08:15:22",
                "2. Registration: Endpoint registered with C2 (HostID: WKS-007)",
                "3. Command Receipt: Receiving encrypted tasking commands",
                "4. Execution: Running remote commands via in-memory PowerShell",
                "5. Active: Maintaining persistent C2 channel"
            ],
            "mitre_tactics": ["TA0011 (Command and Control)"],
            "risk_score": 92,
            "confidence": 95
        },
        
        6: {  # Data Exfiltration
            "threat_indicators": [
                {
                    "type": "Data Transfer",
                    "severity": "CRITICAL",
                    "evidence": "Unusual large file upload: 8.2 GB to cloud storage",
                    "ioc": "Destination: transfer.sh | Files: 247 documents (classified)"
                },
                {
                    "type": "File Access Pattern",
                    "severity": "HIGH",
                    "evidence": "Bulk access to sensitive files outside normal business hours",
                    "ioc": "Time: 02:37 AM | Files: Finance_Q3.xlsx, Salaries.csv, Contracts/"
                },
                {
                    "type": "Compression Activity",
                    "severity": "HIGH",
                    "evidence": "Files compressed with password protection before upload",
                    "ioc": "7zip.exe creating encrypted archive: sensitive_data.7z"
                },
                {
                    "type": "Network Analysis",
                    "severity": "CRITICAL",
                    "evidence": "Upload speed 100x above user's baseline",
                    "ioc": "User avg: 2 MB/day | Today: 8,200 MB in 2 hours"
                }
            ],
            "attack_chain": [
                "1. Collection: Accessed 247 sensitive documents from file shares",
                "2. Staging: Aggregated files to C:\\Temp\\backup\\",
                "3. Preparation: Created password-protected archive",
                "4. Exfiltration: Uploaded to external file sharing service",
                "5. Cleanup: Deleted local staged files (incomplete)"
            ],
            "mitre_tactics": ["TA0009 (Collection)", "TA0010 (Exfiltration)"],
            "risk_score": 91,
            "confidence": 93
        },
        
        7: {  # Malware Execution
            "threat_indicators": [
                {
                    "type": "File Analysis",
                    "severity": "CRITICAL",
                    "evidence": "Malicious executable detected: Emotet Trojan variant",
                    "ioc": "File: invoice_2024.exe | SHA256: 7a3f8d2c... | VT: 54/72 detections"
                },
                {
                    "type": "Behavior Analysis",
                    "severity": "CRITICAL",
                    "evidence": "Process injection into legitimate Windows processes",
                    "ioc": "Malware injected into: explorer.exe, svchost.exe"
                },
                {
                    "type": "Network Activity",
                    "severity": "HIGH",
                    "evidence": "Downloading additional payloads from compromised website",
                    "ioc": "URL: hxxp://compromised-site[.]com/updates/kb4829.dll"
                },
                {
                    "type": "Email Vector",
                    "severity": "HIGH",
                    "evidence": "Spam campaign detected: 150+ similar emails sent internally",
                    "ioc": "Subject: 'Urgent Invoice Payment Required' with malicious attachment"
                }
            ],
            "attack_chain": [
                "1. Delivery: Phishing email with malicious attachment received",
                "2. Execution: User opened attachment, extracted executable",
                "3. Persistence: Created scheduled task for autostart",
                "4. C2 Communication: Contacted command server for instructions",
                "5. Lateral Movement: Attempting to spread via network shares"
            ],
            "mitre_tactics": ["TA0001 (Initial Access)", "TA0002 (Execution)", "TA0003 (Persistence)"],
            "risk_score": 88,
            "confidence": 97
        },
        
        8: {  # Credential Theft
            "threat_indicators": [
                {
                    "type": "Credential Dumping",
                    "severity": "CRITICAL",
                    "evidence": "LSASS memory dumped using ProcDump utility",
                    "ioc": "Process: procdump.exe -ma lsass.exe lsass.dmp"
                },
                {
                    "type": "Tool Detection",
                    "severity": "CRITICAL",
                    "evidence": "Mimikatz credential harvesting tool detected",
                    "ioc": "File: m64.exe | Signature: Mimikatz 2.2.0 x64"
                },
                {
                    "type": "Registry Access",
                    "severity": "HIGH",
                    "evidence": "SAM database access for password hash extraction",
                    "ioc": "HKLM\\SAM\\SAM queried by unauthorized process"
                },
                {
                    "type": "Network Enumeration",
                    "severity": "HIGH",
                    "evidence": "Kerberos ticket enumeration across domain",
                    "ioc": "Tool: Rubeus.exe (Kerberoasting attack)"
                }
            ],
            "attack_chain": [
                "1. Access: Gained local admin via phishing",
                "2. Discovery: Enumerated local and domain accounts",
                "3. Credential Access: Dumped LSASS process memory",
                "4. Extraction: Parsed credentials using Mimikatz offline",
                "5. Impact: 47 domain credentials compromised"
            ],
            "mitre_tactics": ["TA0006 (Credential Access)", "TA0007 (Discovery)"],
            "risk_score": 95,
            "confidence": 98
        },
        
        9: {  # Suspicious Login
            "threat_indicators": [
                {
                    "type": "Authentication Anomaly",
                    "severity": "HIGH",
                    "evidence": "Login from geographically impossible location",
                    "ioc": "Previous: New York, USA (10 min ago) | Current: Beijing, China"
                },
                {
                    "type": "Credential Reuse",
                    "severity": "HIGH",
                    "evidence": "Credentials used from Tor exit node",
                    "ioc": "IP: 185.220.101.15 (Known Tor node) | User: john.smith"
                },
                {
                    "type": "User Behavior",
                    "severity": "MEDIUM",
                    "evidence": "Login at unusual time for this user",
                    "ioc": "Time: 03:22 AM | User's typical hours: 9 AM - 5 PM"
                },
                {
                    "type": "Device Analysis",
                    "severity": "HIGH",
                    "evidence": "Login from previously unseen device/browser",
                    "ioc": "Device: Linux/Chrome 118 | User's normal: Windows/Edge"
                }
            ],
            "attack_chain": [
                "1. Credential Compromise: Password obtained via credential stuffing",
                "2. Initial Access: Login from anonymized Tor network",
                "3. Discovery: Accessed user's email and file shares",
                "4. Collection: Downloaded 50+ emails with attachments",
                "5. Active: Session still ongoing"
            ],
            "mitre_tactics": ["TA0001 (Initial Access)", "TA0009 (Collection)"],
            "risk_score": 76,
            "confidence": 85
        },
        
        10: {  # Unauthorized Access
            "threat_indicators": [
                {
                    "type": "Access Control Violation",
                    "severity": "MEDIUM",
                    "evidence": "User accessed resources outside their department",
                    "ioc": "Marketing user accessed Finance database"
                },
                {
                    "type": "Data Access",
                    "severity": "MEDIUM",
                    "evidence": "Multiple failed permission escalation attempts",
                    "ioc": "15 'Access Denied' events in 5 minutes"
                },
                {
                    "type": "Behavior Pattern",
                    "severity": "MEDIUM",
                    "evidence": "Scanning file shares for sensitive documents",
                    "ioc": "Keywords searched: 'confidential', 'salary', 'financial'"
                }
            ],
            "attack_chain": [
                "1. Initial Access: Valid user credentials (insider threat suspected)",
                "2. Discovery: Systematic enumeration of network shares",
                "3. Collection: Attempted access to restricted resources",
                "4. Active: Still probing for accessible sensitive data"
            ],
            "mitre_tactics": ["TA0007 (Discovery)", "TA0009 (Collection)"],
            "risk_score": 68,
            "confidence": 79
        }
    }
    
    # Update each anomaly with artifacts
    for anomaly_id, artifact_data in artifacts.items():
        artifacts_json = json.dumps(artifact_data)
        
        await conn.execute("""
            UPDATE anomalies 
            SET metadata = metadata || $1::jsonb
            WHERE id = $2
        """, artifacts_json, anomaly_id)
        
        print(f"✅ Added forensic artifacts to anomaly #{anomaly_id}")
    
    # Verify updates
    anomalies = await conn.fetch("SELECT id, endpoint_id, anomaly_type, severity FROM anomalies ORDER BY id")
    print(f"\n📊 Updated {len(anomalies)} anomalies with detailed forensic evidence")
    
    await conn.close()

if __name__ == "__main__":
    asyncio.run(add_artifacts())

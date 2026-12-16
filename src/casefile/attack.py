"""The MITRE ATT&CK techniques casefile knows by name. Reports may only cite IDs in this table, so a
model can't invent a plausible-looking technique ID. Extend as detections grow."""

TECHNIQUES: dict[str, tuple[str, str]] = {
    # id: (name, tactic)
    "T1566.001": ("Phishing: Spearphishing Attachment", "Initial Access"),
    "T1204.002": ("User Execution: Malicious File", "Execution"),
    "T1059.001": ("Command and Scripting Interpreter: PowerShell", "Execution"),
    "T1027": ("Obfuscated Files or Information", "Defense Evasion"),
    "T1105": ("Ingress Tool Transfer", "Command and Control"),
    "T1071.001": ("Application Layer Protocol: Web Protocols", "Command and Control"),
    "T1053.005": ("Scheduled Task/Job: Scheduled Task", "Persistence"),
    "T1003.001": ("OS Credential Dumping: LSASS Memory", "Credential Access"),
    "T1078": ("Valid Accounts", "Defense Evasion / Lateral Movement"),
    "T1021.001": ("Remote Services: Remote Desktop Protocol", "Lateral Movement"),
    "T1560.001": ("Archive Collected Data: Archive via Utility", "Collection"),
    "T1567.002": ("Exfiltration to Cloud Storage", "Exfiltration"),
    "T1070.001": ("Indicator Removal: Clear Windows Event Logs", "Defense Evasion"),
    "T1110": ("Brute Force", "Credential Access"),
}

TACTIC_ORDER = [
    "Initial Access",
    "Execution",
    "Persistence",
    "Defense Evasion",
    "Credential Access",
    "Defense Evasion / Lateral Movement",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
]


def name(tid: str) -> str:
    return TECHNIQUES.get(tid, ("unknown", ""))[0]


def tactic(tid: str) -> str:
    return TECHNIQUES.get(tid, ("", "unknown"))[1]


def is_known(tid: str) -> bool:
    return tid in TECHNIQUES

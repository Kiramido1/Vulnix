"""Reference data for attack classification.

Only mappings the maintainers are confident of are recorded. A missing entry is deliberate: the
classifier then reports "no verified mapping" instead of forcing a category.

Sources:
* OWASP Top 10 2021 - the CWE lists published with each category (https://owasp.org/Top10/).
* OWASP API Security Top 10 2023 (https://owasp.org/API-Security/editions/2023/en/0x11-t10/).
* CAPEC (https://capec.mitre.org/) - attack patterns related to the CWE.
* MITRE ATT&CK Enterprise (https://attack.mitre.org/) - adversary techniques that exploiting the
  weakness would constitute or enable. ATT&CK models adversary behaviour, not software flaws, so
  many weaknesses (most client-side ones) have no technique and are left unmapped.
"""

from __future__ import annotations

from dataclasses import dataclass, field

# --------------------------------------------------------------------------- OWASP Top 10 2021
OWASP_2021: dict[str, tuple[str, set[int]]] = {
    "A01": ("Broken Access Control", {
        22, 23, 35, 59, 200, 201, 219, 264, 275, 276, 284, 285, 352, 359, 377, 402, 425, 441, 497, 538, 540, 548,
        552, 566, 601, 639, 651, 668, 706, 862, 863, 913, 922, 1275}),
    "A02": ("Cryptographic Failures", {
        259, 261, 296, 310, 319, 321, 322, 323, 324, 325, 326, 327, 328, 329, 330, 331, 335, 336, 337, 338, 340,
        347, 523, 720, 757, 759, 760, 780, 818, 916}),
    "A03": ("Injection", {
        20, 74, 75, 77, 78, 79, 80, 83, 87, 88, 89, 90, 91, 93, 94, 95, 96, 97, 98, 99, 100, 113, 116, 138, 184,
        470, 471, 564, 610, 643, 644, 652, 917}),
    "A04": ("Insecure Design", {
        73, 183, 209, 213, 235, 256, 257, 266, 269, 280, 311, 312, 313, 316, 419, 430, 434, 444, 451, 472, 501,
        522, 525, 539, 579, 598, 602, 642, 646, 650, 653, 656, 657, 799, 807, 840, 841, 927, 1021, 1173}),
    "A05": ("Security Misconfiguration", {
        2, 11, 13, 15, 16, 260, 315, 520, 526, 537, 541, 547, 611, 614, 756, 776, 942, 1004, 1032, 1174}),
    "A06": ("Vulnerable and Outdated Components", {937, 1035, 1104}),
    "A07": ("Identification and Authentication Failures", {
        255, 287, 288, 290, 294, 295, 297, 300, 302, 304, 306, 307, 346, 384, 521, 613, 620, 640, 798, 940, 1216}),
    "A08": ("Software and Data Integrity Failures", {345, 353, 426, 494, 502, 565, 784, 829, 830, 915}),
    "A09": ("Security Logging and Monitoring Failures", {117, 223, 532, 778}),
    "A10": ("Server-Side Request Forgery (SSRF)", {918}),
}

# --------------------------------------------------------------------------- OWASP API Top 10 2023
# Applied only to backend/API code and CORS findings.
OWASP_API_2023: dict[int, str] = {
    639: "API1:2023 Broken Object Level Authorization",
    287: "API2:2023 Broken Authentication",
    306: "API2:2023 Broken Authentication",
    798: "API2:2023 Broken Authentication",
    347: "API2:2023 Broken Authentication",
    862: "API5:2023 Broken Function Level Authorization",
    863: "API5:2023 Broken Function Level Authorization",
    918: "API7:2023 Server Side Request Forgery",
    942: "API8:2023 Security Misconfiguration",
    489: "API8:2023 Security Misconfiguration",
    209: "API8:2023 Security Misconfiguration",
}

# --------------------------------------------------------------------------- ATT&CK technique names
ATTACK: dict[str, str] = {
    "T1190": "Exploit Public-Facing Application",
    "T1059": "Command and Scripting Interpreter",
    "T1552.001": "Unsecured Credentials: Credentials In Files",
    "T1078": "Valid Accounts",
    "T1557": "Adversary-in-the-Middle",
    "T1040": "Network Sniffing",
    "T1110": "Brute Force",
    "T1539": "Steal Web Session Cookie",
    "T1195.001": "Supply Chain Compromise: Compromise Software Dependencies and Development Tools",
    "T1611": "Escape to Host",
    "T1610": "Deploy Container",
    "T1083": "File and Directory Discovery",
    "T1592.002": "Gather Victim Host Information: Software",
    "T1021.004": "Remote Services: SSH",
    "T1213.003": "Data from Information Repositories: Code Repositories",
    "T1530": "Data from Cloud Storage",
    "T1068": "Exploitation for Privilege Escalation",
    "T1505.003": "Server Software Component: Web Shell",
    "T1499": "Endpoint Denial of Service",
}

CAPEC: dict[int, str] = {
    66: "SQL Injection", 63: "Cross-Site Scripting (XSS)", 588: "DOM-Based XSS", 591: "Reflected XSS", 592: "Stored XSS",
    88: "OS Command Injection", 126: "Path Traversal", 586: "Object Injection", 664: "Server Side Request Forgery",
    242: "Code Injection", 62: "Cross Site Request Forgery", 103: "Clickjacking", 157: "Sniffing Attacks",
    94: "Adversary in the Middle (AiTM)", 112: "Brute Force", 191: "Read Sensitive Constants Within an Executable",
    61: "Session Fixation", 650: "Upload a Web Shell to a Web Server", 127: "Directory Indexing",
    118: "Collect and Analyze Information", 492: "Regular Expression Exponential Blowup",
    59: "Session Credential Falsification through Prediction", 97: "Cryptanalysis",
    593: "Session Hijacking", 37: "Retrieve Embedded Sensitive Data",
}


@dataclass(frozen=True)
class Weakness:
    """Classification of one CWE."""

    vulnerability_type: str
    attack_type: str
    scenario: str  # {where} is replaced by the affected location; wording is conditional by design
    impacts: tuple[str, ...]
    prerequisites: tuple[str, ...] = ()
    capec: tuple[int, ...] = ()
    attack: tuple[str, ...] = ()
    cia: tuple[str, str, str] = ("UNKNOWN", "UNKNOWN", "UNKNOWN")  # typical C / I / A when nothing better is known
    server_side: bool = False  # T1190 is offered only for server-side weaknesses
    extra: dict[str, str] = field(default_factory=dict)


_REACH = "The affected code must be reachable with attacker-controlled input"

WEAKNESSES: dict[int, Weakness] = {
    88: Weakness("Argument Injection", "Argument Injection",
                 "If attacker-controlled input is passed as a program argument at {where} and can begin with '-', the "
                 "program could interpret it as an option.",
                 ("Changed behaviour of the invoked program, depending on the options it accepts",),
                 (_REACH, "The invoked program must accept an option that is useful to an attacker"),
                 (), (), ("LOW", "LOW", "LOW"), True),
    89: Weakness("SQL Injection", "Database Injection",
                 "If attacker-controlled input reaches the query built at {where}, it could change the SQL statement "
                 "that the database executes.",
                 ("Unauthorized reading of database contents", "Authentication bypass where the query guards a login",
                  "Modification or deletion of data"),
                 (_REACH, "The database account's privileges bound what the injected statement can do"),
                 (66,), ("T1190",), ("HIGH", "HIGH", "LOW"), True),
    79: Weakness("Cross-Site Scripting (XSS)", "Cross-Site Scripting",
                 "If untrusted data reaches the HTML sink at {where} without encoding, script supplied by an attacker "
                 "could run in the browser of a user who views the page.",
                 ("Script execution in a victim's browser session", "Theft of session data readable by script",
                  "Actions performed as the victim"),
                 ("A victim must load the affected page or follow a crafted link", "The injected data must reach the sink unencoded"),
                 (63,), (), ("LOW", "LOW", "NONE")),
    78: Weakness("OS Command Injection", "OS Command Injection",
                 "If attacker-controlled input reaches the command executed at {where}, additional operating-system "
                 "commands could run with the privileges of the application process.",
                 ("Execution of arbitrary operating-system commands", "Full compromise of the application host account"),
                 (_REACH,), (88,), ("T1190", "T1059"), ("HIGH", "HIGH", "HIGH"), True),
    77: Weakness("Command Injection", "Command Injection",
                 "If attacker-controlled input reaches the command built at {where}, its meaning could be changed.",
                 ("Execution of unintended commands",), (_REACH,), (88,), ("T1190", "T1059"), ("HIGH", "HIGH", "HIGH"), True),
    22: Weakness("Path Traversal", "Directory Traversal",
                 "If attacker-controlled input reaches the file path used at {where}, sequences such as '../' could "
                 "address files outside the intended directory.",
                 ("Disclosure of files readable by the application", "Overwrite or deletion of files where the path is written to"),
                 (_REACH, "File-system permissions of the application account bound the reachable files"),
                 (126,), ("T1190",), ("HIGH", "LOW", "NONE"), True),
    502: Weakness("Insecure Deserialization", "Deserialization of Untrusted Data",
                  "If attacker-controlled bytes reach the deserializer at {where}, crafted objects could be "
                  "instantiated; with a suitable gadget this can lead to code execution.",
                  ("Remote code execution where a usable gadget chain exists", "Tampering with application objects", "Denial of service"),
                  (_REACH, "Impact depends on the classes available to the deserializer"),
                  (586,), ("T1190",), ("HIGH", "HIGH", "HIGH"), True),
    918: Weakness("Server-Side Request Forgery (SSRF)", "Server-Side Request Forgery",
                  "If an attacker controls the URL requested at {where}, the server could be made to send requests to "
                  "internal services or cloud metadata endpoints it can reach.",
                  ("Access to internal-only services", "Disclosure of cloud instance credentials via metadata endpoints", "Internal network scanning"),
                  (_REACH, "The server must have network access to the internal targets"),
                  (664,), ("T1190",), ("HIGH", "LOW", "NONE"), True),
    94: Weakness("Code Injection", "Code Injection",
                 "If attacker-controlled input reaches the dynamic code evaluation at {where}, attacker-supplied code "
                 "could execute inside the application.",
                 ("Execution of arbitrary code in the application process",), (_REACH,),
                 (242,), ("T1190", "T1059"), ("HIGH", "HIGH", "HIGH"), True),
    611: Weakness("XML External Entity (XXE) Injection", "XML External Entity Injection",
                  "If attacker-supplied XML is parsed at {where} with external entities enabled, the parser could read "
                  "local files or make outbound requests.",
                  ("Disclosure of local files", "Server-side request forgery through entity resolution", "Denial of service"),
                  (_REACH,), (), ("T1190",), ("HIGH", "NONE", "LOW"), True),
    352: Weakness("Cross-Site Request Forgery (CSRF)", "Cross-Site Request Forgery",
                  "A site controlled by an attacker could cause a logged-in user's browser to send state-changing "
                  "requests that the application accepts as intended by the user.",
                  ("Unwanted state-changing actions performed as the victim",),
                  ("The victim must be authenticated and visit an attacker-controlled page", "Cookies must be sent on cross-site requests"),
                  (62,), (), ("NONE", "HIGH", "NONE")),
    601: Weakness("Open Redirect", "URL Redirection to Untrusted Site",
                  "A link to the trusted site could send users on to a destination chosen by an attacker.",
                  ("Phishing that abuses the trusted domain", "Leak of tokens carried in redirect URLs"),
                  ("A victim must follow a crafted link",), (), (), ("LOW", "LOW", "NONE")),
    287: Weakness("Improper Authentication", "Authentication Bypass",
                  "The authentication logic at {where} could let a request be accepted without valid proof of identity.",
                  ("Unauthorized account or function access",), ("Depends on how the weak check is reached",),
                  (), ("T1078",), ("HIGH", "HIGH", "NONE"), True),
    306: Weakness("Missing Authentication for Critical Function", "Authentication Bypass",
                  "The function at {where} appears reachable without authentication.",
                  ("Unauthenticated use of a sensitive function",), ("The function must be network reachable",),
                  (), ("T1190",), ("HIGH", "HIGH", "LOW"), True),
    798: Weakness("Hard-coded Credentials", "Credential Abuse",
                  "Anyone who can read {where} (repository access, a leaked build artefact, or history) obtains the "
                  "credential and could authenticate to the service it protects.",
                  ("Unauthorized access to the system the credential belongs to", "Lateral movement using the credential's privileges"),
                  ("Read access to the file or its history", "The credential must still be valid (not verified by vulnix)"),
                  (191,), ("T1552.001", "T1078"), ("HIGH", "HIGH", "LOW")),
    321: Weakness("Hard-coded Cryptographic Key", "Credential Abuse",
                  "Anyone who can read {where} obtains the key and could decrypt data or forge signatures that depend on it.",
                  ("Decryption of protected data", "Forgery of signed tokens or messages"),
                  ("Read access to the file or its history",), (191,), ("T1552.001",), ("HIGH", "HIGH", "NONE")),
    312: Weakness("Cleartext Storage of Sensitive Information", "Credential Abuse",
                  "Sensitive values stored in clear at {where} are exposed to anyone with read access to that location.",
                  ("Disclosure of credentials or sensitive data",), ("Read access to the storage location",),
                  (37,), ("T1552.001",), ("HIGH", "NONE", "NONE")),
    319: Weakness("Cleartext Transmission", "Network Interception",
                  "Data sent without transport encryption could be read or altered by anyone positioned on the network path.",
                  ("Disclosure of transmitted data including credentials and session tokens", "Tampering with responses"),
                  ("A position on the network path between client and server",), (157, 94), ("T1040", "T1557"), ("HIGH", "LOW", "NONE")),
    295: Weakness("Improper Certificate Validation", "Adversary-in-the-Middle",
                  "Because the certificate check is absent or fails at {where}, a party on the network path could "
                  "impersonate the server without being detected.",
                  ("Interception and modification of the encrypted session",),
                  ("A position on the network path between client and server",), (94,), ("T1557",), ("HIGH", "HIGH", "NONE")),
    326: Weakness("Inadequate Encryption Strength", "Cryptographic Weakness",
                  "The protection at {where} relies on parameters that are below current strength recommendations.",
                  ("Reduced cost of recovering protected data or keys",), ("Requires captured traffic or data and sufficient computation",),
                  (97,), (), ("LOW", "LOW", "NONE")),
    327: Weakness("Broken or Risky Cryptographic Algorithm", "Cryptographic Weakness",
                  "The algorithm or protocol used at {where} has known weaknesses that can reduce the protection it provides.",
                  ("Possible interception or downgrade under suitable conditions", "Forgery where the algorithm protects integrity"),
                  ("Typically a network position or access to the protected data", "Often requires significant effort"),
                  (97,), (), ("LOW", "LOW", "NONE")),
    328: Weakness("Weak Hash", "Cryptographic Weakness",
                  "The hash function used at {where} is not collision- or preimage-resistant enough for security use.",
                  ("Feasible cracking of hashed secrets", "Collision-based forgery where the hash protects integrity"),
                  ("Access to the hashed values",), (97,), (), ("LOW", "LOW", "NONE")),
    916: Weakness("Weak Password Hashing", "Offline Password Cracking",
                  "Passwords hashed at {where} without a slow key-derivation function could be recovered quickly if the hashes leak.",
                  ("Recovery of user passwords after a database disclosure",), ("The attacker must first obtain the stored hashes",),
                  (), ("T1110",), ("HIGH", "NONE", "NONE")),
    330: Weakness("Insufficiently Random Values", "Prediction of Security Tokens",
                  "Values generated at {where} with a non-cryptographic generator could be predicted by an attacker.",
                  ("Guessing of session identifiers, reset tokens or keys",), ("The attacker needs to observe or infer generator output",),
                  (59,), (), ("HIGH", "LOW", "NONE")),
    347: Weakness("Improper Verification of Cryptographic Signature", "Token Forgery",
                  "Because the signature is not verified at {where}, a forged or altered token could be accepted.",
                  ("Impersonation of other users", "Privilege escalation through forged claims"),
                  ("The attacker must be able to present a token to the application",), (), ("T1078",), ("HIGH", "HIGH", "NONE"), True),
    434: Weakness("Unrestricted File Upload", "Malicious File Upload",
                  "If the upload handled at {where} accepts files without restricting type and location, an attacker "
                  "could store a file that the server later executes or serves.",
                  ("Remote code execution where uploaded files are executable", "Stored cross-site scripting", "Disk exhaustion"),
                  (_REACH, "The upload directory must be served or executed by the server"),
                  (650,), ("T1190", "T1505.003"), ("HIGH", "HIGH", "HIGH"), True),
    862: Weakness("Missing Authorization", "Broken Access Control",
                  "No authorization check was detected for the function at {where}; if none is applied elsewhere, any "
                  "caller who can reach it could use it.",
                  ("Access to data or functions belonging to other users", "Privilege escalation"),
                  ("The function must be reachable", "No authorization enforced by middleware not visible to the scanner"),
                  (), (), ("HIGH", "HIGH", "NONE"), True),
    639: Weakness("Insecure Direct Object Reference (IDOR)", "Broken Access Control",
                  "Object identifiers supplied by the client at {where} could be changed to access another user's objects.",
                  ("Access to other users' records",), ("An authenticated session is usually required",),
                  (), (), ("HIGH", "LOW", "NONE"), True),
    200: Weakness("Information Exposure", "Information Disclosure",
                  "Information exposed at {where} helps an attacker understand the system and choose further attacks.",
                  ("Disclosure of technical details useful for targeting",), (), (118,), ("T1592.002",), ("LOW", "NONE", "NONE")),
    209: Weakness("Error Message Information Leak", "Information Disclosure",
                  "Detailed errors returned at {where} could reveal internal paths, queries or stack traces to a caller.",
                  ("Disclosure of implementation details that aid further attacks",), ("An error condition must be triggerable",),
                  (118,), (), ("LOW", "NONE", "NONE")),
    548: Weakness("Directory Listing", "Information Disclosure",
                  "The directory index at {where} lets anyone enumerate and download the files it contains.",
                  ("Discovery of files not meant to be linked", "Download of backups or configuration left in the directory"),
                  ("Network access to the server",), (127,), ("T1083",), ("LOW", "NONE", "NONE")),
    538: Weakness("Exposed Sensitive File", "Information Disclosure",
                  "The file served at {where} is retrievable by anyone who requests its URL.",
                  ("Disclosure of source code, configuration or credentials contained in the file",),
                  ("Network access to the server",), (), (), ("HIGH", "NONE", "NONE")),
    614: Weakness("Cookie Without Secure Flag", "Session Token Exposure",
                  "The cookie could be sent over an unencrypted connection, where a party on the network path could read it.",
                  ("Session hijacking if the cookie carries a session",),
                  ("A network position and a request made over plain HTTP",), (593,), ("T1539",), ("LOW", "LOW", "NONE")),
    1004: Weakness("Cookie Without HttpOnly Flag", "Session Token Exposure",
                   "Script running in the page can read the cookie, so a cross-site scripting flaw would expose it.",
                   ("Session theft in combination with a script-injection flaw",),
                   ("Requires a separate script-injection vulnerability",), (593,), ("T1539",), ("LOW", "NONE", "NONE")),
    1275: Weakness("Cookie With Improper SameSite Attribute", "Cross-Site Request Forgery",
                   "The cookie is sent on cross-site requests, which removes a browser-level defence against request forgery.",
                   ("Cross-site request forgery where no other protection exists",),
                   ("The victim must visit an attacker-controlled page while authenticated",), (62,), (), ("NONE", "LOW", "NONE")),
    942: Weakness("Permissive Cross-Origin Policy (CORS)", "Cross-Origin Abuse",
                  "The cross-origin policy observed at {where} lets pages on other origins read responses.",
                  ("Cross-origin reading of data returned to an authenticated user, where credentials are allowed",),
                  ("A victim must visit an attacker-controlled page", "Readable data must depend on the victim's credentials"),
                  (), (), ("LOW", "NONE", "NONE")),
    1021: Weakness("Clickjacking (UI Redress)", "Clickjacking",
                   "The page can be embedded in a frame on another site, where a user could be tricked into clicking controls.",
                   ("Unintended actions performed by a tricked user",),
                   ("The victim must be authenticated and interact with an attacker-controlled page",), (103,), (), ("NONE", "LOW", "NONE")),
    693: Weakness("Missing Protection Mechanism", "Defence-in-Depth Gap",
                  "A browser or platform defence that would limit the effect of other flaws is absent at {where}.",
                  ("Higher impact of another vulnerability if one is present",),
                  ("Not exploitable alone: requires a separate vulnerability",), (), (), ("NONE", "NONE", "NONE")),
    16: Weakness("Security Misconfiguration", "Abuse of Misconfiguration",
                 "The setting at {where} departs from a secure configuration.",
                 ("Depends on the setting; see the finding description",), (), (), (), ("UNKNOWN", "UNKNOWN", "UNKNOWN")),
    250: Weakness("Execution with Unnecessary Privileges", "Privilege Escalation",
                  "The workload defined at {where} runs with more privilege than it needs, so compromising it gives an "
                  "attacker that privilege.",
                  ("Container escape or host compromise following an application compromise",),
                  ("The attacker must first gain code execution inside the workload",), (), ("T1611",), ("HIGH", "HIGH", "HIGH")),
    269: Weakness("Improper Privilege Management", "Privilege Escalation",
                  "Privileges granted at {where} exceed what the component requires.",
                  ("Escalation from a limited foothold to broader control",), ("An initial foothold is required",),
                  (), ("T1068",), ("HIGH", "HIGH", "HIGH")),
    732: Weakness("Incorrect Permission Assignment", "Unauthorized File Access",
                  "Permissions on {where} allow access by users who should not have it.",
                  ("Disclosure or modification of the resource by other local users",), ("Local access to the system",),
                  (), (), ("HIGH", "HIGH", "NONE")),
    284: Weakness("Improper Access Control", "Unauthorized Access",
                  "Access to the resource defined at {where} is not restricted to the parties that need it.",
                  ("Unauthorized access to the exposed resource",), ("Network reachability of the resource",),
                  (), (), ("HIGH", "LOW", "LOW")),
    377: Weakness("Insecure Temporary File", "Local File Tampering",
                  "The temporary file created at {where} has a predictable name or unsafe creation, allowing another "
                  "local user to interfere.",
                  ("Disclosure or corruption of data written to the file",), ("A local account on the same host",),
                  (), (), ("LOW", "LOW", "NONE")),
    489: Weakness("Active Debug Code", "Abuse of Debug Functionality",
                  "Debug functionality enabled at {where} exposes diagnostic detail and, in some frameworks, interactive consoles.",
                  ("Disclosure of source, settings and secrets through debug pages", "Code execution where an interactive debugger is exposed"),
                  ("The debug-enabled build must be deployed and reachable",), (), ("T1190",), ("HIGH", "LOW", "NONE"), True),
    307: Weakness("No Limit on Authentication Attempts", "Brute Force",
                  "Repeated guesses are not limited at {where}, so passwords could be tried at scale.",
                  ("Account takeover through password guessing",), ("Network access to the login interface",),
                  (112,), ("T1110",), ("HIGH", "LOW", "NONE")),
    384: Weakness("Session Fixation", "Session Hijacking",
                  "A session identifier chosen before login could remain valid after it, letting whoever set it share the session.",
                  ("Takeover of the victim's authenticated session",), ("The attacker must be able to set the victim's session identifier",),
                  (61,), (), ("HIGH", "HIGH", "NONE")),
    427: Weakness("Dependency Confusion Risk", "Supply Chain Compromise",
                  "The package configuration at {where} can resolve a name from more than one registry, so a package "
                  "published under the same name on a public registry could be installed instead of the intended one.",
                  ("Execution of attacker-supplied code during install or at runtime",),
                  ("An internal package name must be unclaimed on the public registry and known to the attacker",),
                  (), ("T1195.001",), ("HIGH", "HIGH", "HIGH")),
    353: Weakness("Missing Integrity Check", "Supply Chain Tampering",
                  "Artifacts referenced at {where} are fetched without an integrity value, so a changed artifact would go unnoticed.",
                  ("Installation of a tampered dependency",), ("Compromise of the registry, mirror or transport",),
                  (), ("T1195.001",), ("NONE", "HIGH", "NONE")),
    829: Weakness("Inclusion of Functionality from Untrusted Source", "Supply Chain Compromise",
                  "Code fetched at {where} from a source outside the project's control is executed without verification.",
                  ("Execution of attacker-supplied code if the source or transport is compromised",),
                  ("Compromise of the remote source or of the connection to it",), (), ("T1195.001",), ("HIGH", "HIGH", "HIGH")),
    1104: Weakness("Unmaintained Third-Party Component", "Component Exploitation",
                   "The component at {where} no longer receives security fixes, so newly found flaws stay unpatched.",
                   ("Exposure to vulnerabilities that will not be fixed upstream",), (), (), (), ("UNKNOWN", "UNKNOWN", "UNKNOWN")),
    400: Weakness("Uncontrolled Resource Consumption", "Denial of Service",
                  "Requests handled at {where} could consume disproportionate resources.",
                  ("Degraded or unavailable service",), ("Ability to send requests to the affected function",),
                  (), ("T1499",), ("NONE", "NONE", "HIGH")),
    770: Weakness("Missing Resource Limits", "Denial of Service",
                  "No resource limit is defined at {where}, so one workload could exhaust shared capacity.",
                  ("Degraded availability of co-located workloads",), ("A workload must misbehave or be driven to consume resources",),
                  (), (), ("NONE", "NONE", "LOW")),
    1333: Weakness("Inefficient Regular Expression (ReDoS)", "Denial of Service",
                   "A crafted input matched at {where} could take exponential time to evaluate.",
                   ("Degraded or unavailable service",), (_REACH,), (492,), ("T1499",), ("NONE", "NONE", "HIGH")),
    1321: Weakness("Prototype Pollution", "Object Injection",
                   "Attacker-controlled keys merged at {where} could modify object prototypes shared across the application.",
                   ("Tampering with application logic", "Denial of service", "Code execution in combination with a suitable gadget"),
                   (_REACH,), (), (), ("LOW", "LOW", "LOW")),
    20: Weakness("Improper Input Validation", "Malformed Input Abuse",
                 "Input accepted at {where} is not validated as strictly as the code that consumes it assumes.",
                 ("Depends on how the unvalidated input is used",), (_REACH,), (), (), ("UNKNOWN", "UNKNOWN", "UNKNOWN")),
    787: Weakness("Out-of-Bounds Write", "Memory Corruption",
                  "Crafted input processed at {where} could write outside an allocated buffer.",
                  ("Crash of the process", "Code execution under suitable conditions"), (_REACH,), (), (), ("HIGH", "HIGH", "HIGH")),
    125: Weakness("Out-of-Bounds Read", "Memory Disclosure",
                  "Crafted input processed at {where} could cause memory outside a buffer to be read.",
                  ("Disclosure of process memory", "Crash of the process"), (_REACH,), (), (), ("HIGH", "NONE", "LOW")),
    416: Weakness("Use After Free", "Memory Corruption",
                  "Memory used after release at {where} could be controlled by crafted input.",
                  ("Crash of the process", "Code execution under suitable conditions"), (_REACH,), (), (), ("HIGH", "HIGH", "HIGH")),
    532: Weakness("Sensitive Information in Logs", "Information Disclosure",
                  "Sensitive values written to logs at {where} are exposed to anyone with access to the log storage.",
                  ("Disclosure of credentials or personal data through logs",), ("Read access to the logs",), (), (), ("LOW", "NONE", "NONE")),
    521: Weakness("Weak Password Requirements", "Brute Force",
                  "The password policy at {where} permits passwords that are easy to guess.",
                  ("Account takeover through guessing",), ("Network access to the login interface",), (112,), ("T1110",), ("HIGH", "LOW", "NONE")),
    117: Weakness("Log Injection", "Log Forging",
                  "Untrusted data written to logs at {where} could insert forged entries.",
                  ("Misleading audit trails",), (_REACH,), (), (), ("NONE", "LOW", "NONE")),
    113: Weakness("HTTP Response Splitting", "HTTP Header Injection",
                  "If attacker-controlled data containing line breaks reaches the response header set at {where}, extra "
                  "headers or a second response could be injected.",
                  ("Cache poisoning", "Cross-site scripting through injected responses"), (_REACH,), (), (), ("LOW", "LOW", "NONE")),
}

# Aliases: closely related CWEs share an entry.
for _alias, _target in {23: 22, 35: 22, 36: 22, 73: 22, 95: 94, 96: 94, 98: 94, 917: 94, 80: 79, 83: 79, 87: 79,
                        259: 798, 522: 312, 256: 312, 311: 319, 523: 319, 297: 295, 296: 295, 338: 330, 331: 330,
                        863: 862, 285: 862, 497: 200, 201: 200, 552: 538, 540: 538, 276: 732, 119: 787, 122: 787,
                        121: 787, 476: 400, 674: 400, 835: 400, 1035: 1104, 937: 1104, 290: 287, 288: 287,
                        915: 1321, 94: 94, 644: 113, 93: 113, 310: 327, 757: 327, 494: 829}.items():
    WEAKNESSES.setdefault(_alias, WEAKNESSES[_target])

# --------------------------------------------------------------------------- rule-specific refinements
# (rule id prefix) -> overrides applied on top of the CWE entry. Used where the rule knows more than the CWE.
RULE_OVERRIDES: list[tuple[str, dict[str, object]]] = [
    ("SAST-JS-XSS", {"capec": (588, 63), "vulnerability_type": "DOM-based Cross-Site Scripting"}),
    ("HOST-SSH-ROOT-LOGIN", {"attack": ("T1021.004", "T1110"), "vulnerability_type": "SSH Root Login Permitted", "attack_type": "Remote Service Abuse"}),
    ("HOST-SSH-PASSWORD-AUTH", {"attack": ("T1021.004", "T1110"), "vulnerability_type": "SSH Password Authentication Enabled", "attack_type": "Brute Force"}),
    ("HOST-SSH-EMPTY-PASSWORDS", {"attack": ("T1021.004", "T1078")}),
    ("HOST-DOCKER-TCP-SOCKET", {"attack": ("T1610", "T1611"), "vulnerability_type": "Unauthenticated Docker API", "attack_type": "Container Runtime Takeover"}),
    ("INFRA-COMPOSE-DOCKER-SOCKET", {"attack": ("T1611",), "vulnerability_type": "Docker Socket Mounted into Container"}),
    ("INFRA-COMPOSE-PRIVILEGED", {"attack": ("T1611",), "vulnerability_type": "Privileged Container"}),
    ("INFRA-K8S-PRIVILEGED", {"attack": ("T1611",), "vulnerability_type": "Privileged Container"}),
    ("INFRA-K8S-HOSTPATH", {"attack": ("T1611",)}),
    ("WEB-EXPOSED-GIT", {"attack": ("T1213.003",), "vulnerability_type": "Exposed Version-Control Metadata"}),
    ("WEB-EXPOSED-ENV", {"attack": ("T1552.001",), "vulnerability_type": "Exposed Environment File"}),
    ("INFRA-TF-S3-PUBLIC", {"attack": ("T1530",), "vulnerability_type": "Publicly Accessible Storage Bucket"}),
    ("INFRA-TF-GCP-PUBLIC-BUCKET", {"attack": ("T1530",), "vulnerability_type": "Publicly Accessible Storage Bucket"}),
    ("SECRET-", {"attack": ("T1552.001", "T1078")}),
]

# Fallback when a finding has no CWE: classify by category only, with no framework mappings claimed.
CATEGORY_FALLBACK: dict[str, tuple[str, str]] = {
    "HTTP_SECURITY": ("HTTP Security Header Weakness", "Defence-in-Depth Gap"),
    "COOKIE_SECURITY": ("Cookie Attribute Weakness", "Session Token Exposure"),
    "CORS": ("Cross-Origin Policy Weakness", "Cross-Origin Abuse"),
    "TLS": ("Transport Security Weakness", "Cryptographic Weakness"),
    "WEB_SERVER": ("Web Server Misconfiguration", "Abuse of Misconfiguration"),
    "SERVER_CONFIG": ("Server Configuration Weakness", "Abuse of Misconfiguration"),
    "DEPENDENCY": ("Vulnerable Dependency", "Component Exploitation"),
    "SOURCE_CODE": ("Source Code Weakness", "Depends on the weakness"),
    "SECRET": ("Exposed Secret", "Credential Abuse"),
    "INFRASTRUCTURE": ("Infrastructure Misconfiguration", "Abuse of Misconfiguration"),
    "HOST": ("Host Configuration Weakness", "Abuse of Misconfiguration"),
}

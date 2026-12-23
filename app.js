"use strict";
const lessons = [
{
 id:"sentinel", icon:"CLD", title:"Azure sign-in review", sub:"Microsoft Sentinel", category:"Security operations", time:"4–5 min",
 description:"A fictional identity alert flags repeated authentication failures in Azure. Inspect the sign-in events, run a simulated KQL filter, then decide what warrants investigation.",
 why:"I review Azure logs and security events in Microsoft Sentinel to understand whether observed activity needs further attention.",
 evidenceTitle:"SigninLogs · synthetic events", type:"signin", source:["Microsoft Learn: SigninLogs schema","https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs"],
 headers:["UTC","Account","Source IP","ResultType","Conditional access"],
 rows:[
 {c:["08:04","jordan@lab.example","192.0.2.15",["0 · Success","good"],"success"],d:"Jordan signs in from the familiar office egress address on managed device LAB-07. Baseline: this account normally uses this device and network.",result:"0"},
 {c:["08:09","alex@lab.example","203.0.113.41",["50126 · Failed","bad"],"notApplied"],d:"Invalid credentials reported. This fictional source address is not in the established baseline. One failed login alone does not establish malicious activity.",result:"50126"},
 {c:["08:10","taylor@lab.example","203.0.113.41",["50126 · Failed","bad"],"notApplied"],d:"A second account sees invalid credentials from the same source within one minute.",result:"50126"},
 {c:["08:12","jordan@lab.example","203.0.113.41",["50126 · Failed","bad"],"notApplied"],d:"A third account fails from that source. Correlate account, IP and time window rather than treating each row in isolation.",result:"50126"},
 {c:["08:14","jordan@lab.example","203.0.113.41",["0 · Success","warn"],"notApplied"],d:"The unfamiliar source now has a successful sign-in for Jordan. No managed-device identifier is present in this simulated event; Conditional Access was not applied. This is suspicious, not definitive proof of compromise.",result:"0"},
 {c:["08:23","alex@lab.example","192.0.2.15",["0 · Success","good"],"success"],d:"Alex signs in from the established office egress address. Review baseline and client details before treating a successful sign-in as suspicious.",result:"0"}
 ],
 qs:[
 {q:"Which pattern deserves the closest look?",a:["Jordan’s 08:04 office sign-in","Three failures across accounts, then a success from 203.0.113.41","Alex’s later office sign-in","Every successful sign-in equally"],correct:1,ex:"Repeated failures across accounts from one source followed by a success is a meaningful correlation. Consider credential guessing or spraying, but validate the context before concluding compromise."},
 {q:"What should you investigate next before labeling the account compromised?",a:["Whether the IP address looks unusual, by itself","Delete all unsuccessful sign-in events","Authentication details, device context, account baseline and session activity","Assume MFA was completed because the sign-in succeeded"],correct:2,ex:"A success code means authentication succeeded, not that the activity is legitimate. Device, authentication method, policy results and post-sign-in activity can strengthen or weaken the suspicion."},
 {q:"Run the failures-only filter. What might it hide?",a:["The successful sign-in that makes the pattern more concerning","All failed attempts from that IP","The source IP address column","The invalid credential result codes"],correct:0,ex:"A narrow query is useful for finding failures; it omits successful events. Pivot back to the complete timeline to see whether a failure was followed by a success."}
 ]
},
{
 id:"endpoint",icon:"END",title:"Endpoint alert triage",sub:"Process & event logs",category:"Security operations",time:"3–4 min",
 description:"An endpoint alert points to a process on LAB-07, a fictional workstation. Review the process chain and compare it to expected administrative activity.",
 why:"Endpoint telemetry helps contextualize security events; my incident response training covered triage and containment.",
 evidenceTitle:"Endpoint telemetry · LAB-07",type:"endpoint",source:["Microsoft Learn: Windows Event 4688","https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688"],
 headers:["UTC","Event","Parent process","New process","Context"],
 rows:[
 {c:["10:02:11","4688","explorer.exe","winword.exe",["Normal","info"]],d:"Employee opens an office document. Starting a word processor is common and not inherently malicious.",host:"user"},
 {c:["10:02:17","4688","winword.exe","powershell.exe",["Review","warn"]],d:"The office process starts a shell unexpectedly; this is unusual for the workstation baseline. Look at the command context, document provenance, process tree and endpoint detections.",host:"user"},
 {c:["10:02:20","Network event","powershell.exe","203.0.113.88",["Review","warn"]],d:"A network telemetry event records a connection from the unusual child process. Correlated evidence increases concern. The destination is a documentation-only IP.",host:"user"},
 {c:["10:10:03","4688","inventory-agent.exe","powershell.exe",["Expected","good"]],d:"A signed, approved inventory agent starts a maintenance script at its scheduled time. This is known activity in the fictional environment.",host:"maintenance"},
 {c:["10:10:07","Network event","inventory-agent.exe","192.0.2.10",["Expected","good"]],d:"Inventory agent connects to approved management infrastructure. Verify the signature and schedule if uncertain.",host:"maintenance"}
 ],
 qs:[
 {q:"Which observation is most unusual in this environment?",a:["An employee opens Word","An approved agent performs its scheduled maintenance","The Office process launches a shell that then makes an unexpected connection","An endpoint has multiple running processes"],correct:2,ex:"Parent-child relationships and subsequent network events are stronger evidence than a process name alone. The unusual chain merits further review."},
 {q:"Which additional records would best help you validate this alert?",a:["Only the hostname","Process arguments, file hash and provenance, endpoint detection evidence, and connection context","The number of installed applications","The computer’s screen resolution"],correct:1,ex:"Correlating independent telemetry helps distinguish normal administrative use from suspicious behavior. A tool such as PowerShell can be legitimate or misused."},
 {q:"If the evidence confirms active malicious activity, what is an appropriate response under the incident plan?",a:["Ignore it until the next scan","Delete every log and shut down unrelated systems","Post the evidence publicly","Escalate, contain the affected endpoint if authorized, and preserve relevant evidence"],correct:3,ex:"Follow the incident plan and your authorization. Containment limits further harm; preserving evidence supports investigation and recovery."}
 ]
},
{
 id:"nessus",icon:"VUL",title:"Vulnerability prioritization",sub:"Nessus scan review",category:"Vulnerability assessment",time:"4–5 min",
 description:"A scheduled, authorized scan identifies four fictional findings across different assets. Select a finding to inspect its context. Decide what to prioritize, not just what has the largest score.",
 why:"I run Tenable Nessus scans, review flagged vulnerabilities and consider the systems affected.",
 evidenceTitle:"Simulated vulnerability scan results",type:"vuln",source:["FIRST: CVSS specification","https://www.first.org/cvss/v4.0/specification-document"],
 headers:["Asset","Finding","CVSS*","Exposure","Asset role"],
 rows:[
 {c:["PORTAL-01","Unpatched web service",["8.8 · High","bad"],"Internet-facing","Business-critical"],d:"Fictional authenticated scan confirms the outdated service version on a customer portal. Public exposure and business importance increase remediation urgency. Verify the advisory, affected version and mitigations with the owner.",cvss:8.8,exposure:"public"},
 {c:["LAB-VM-02","Outdated package",["9.8 · Critical","bad"],"Isolated","Test environment"],d:"The highest illustrative CVSS score is on an isolated test VM with no production route; still remediate, but validate exposure and risk. Isolation is not a reason to ignore the finding.",cvss:9.8,exposure:"internal"},
 {c:["FILE-03","Weak TLS configuration",["5.9 · Medium","warn"],"Internal","Shared file server"],d:"Review the service configuration and current security policy; plan remediation and verification with the system owner.",cvss:5.9,exposure:"internal"},
 {c:["APP-DEV-01","Version disclosure",["3.1 · Low","info"],"Internal","Development"],d:"Fictional informational exposure rated low in this exercise. Validate need, apply appropriate hardening and document disposition.",cvss:3.1,exposure:"internal"}
 ],
 qs:[
 {q:"Given only the supplied context, which finding most urgently warrants assessment for remediation?",a:["PORTAL-01 — exposed business-critical web service","LAB-VM-02 — only because its CVSS score is highest","APP-DEV-01 — lowest score first","All findings have identical priority"],correct:0,ex:"PORTAL-01 warrants urgent assessment because it is exposed and critical to the business. CVSS severity matters, but exposure, exploitability, impact and controls also inform remediation priority."},
 {q:"How should you validate a scan finding before assigning remediation?",a:["Assume every detection proves exploitation","Compare plugin evidence and the actual service/configuration against the applicable advisory; consider compensating controls","Change the severity rating randomly","Remove the finding if it is inconvenient"],correct:1,ex:"Scanner output is evidence, not proof of exploitation. Validate the detection and affected asset, document applicable controls, and coordinate with the system owner."},
 {q:"What closes the remediation loop?",a:["Only creating a ticket","Changing the finding to informational","Apply the approved fix, re-scan or otherwise verify it, then document the result","Waiting for a future alert without follow-up"],correct:2,ex:"Remediation is not complete merely because work was requested. Verification and documentation establish whether the risk was actually addressed."}
 ]
},
{
 id:"exposure",icon:"EXP",title:"Threat exposure alerts",sub:"Early-warning correlation",category:"Threat intelligence · Project demo",time:"4–5 min",
 description:"Imagine three new threat reports arrive. Instead of investigating every report manually, run a correlation against a fictional organization's inventory, identities and logs to find which threats may be relevant to it.",
 why:"My Threat Exposure Fusion Platform is a project in development. This read-only proof of concept demonstrates how emerging intelligence can be compared with an authorized environment to surface actionable leads, without assuming a match means compromise.",
 evidenceTitle:"Threat Exposure Fusion Engine",type:"exposure",source:["NIST: Zero-day attack","https://csrc.nist.gov/glossary/term/zero_day_attack"],source2:["CISA: Known Exploited Vulnerabilities","https://www.cisa.gov/known-exploited-vulnerabilities-catalog"],source3:["Microsoft Learn: Threat indicator matching","https://learn.microsoft.com/en-us/azure/sentinel/use-threat-indicators-in-analytics-rules"],source4:["Have I Been Pwned: Verified domain search","https://haveibeenpwned.com/API/v3"],
 feeds:[
 {id:"vulnerability",title:"Emerging vulnerability",short:"Vendor bulletin",priority:"Urgent",status:"bad",source:"Fictional vendor advisory · new report",label:"LAB-ADV-042",summary:"The invented Northstar Access Gateway vendor reports active exploitation of an emerging vulnerability affecting versions 4.2.0 to 4.2.4, inclusive. No CVE or patch has been announced in this hypothetical scenario.",criteria:"Match vendor/product and affected software versions; prioritize exposed systems.",product:"Northstar Access Gateway",min:"4.2.0",max:"4.2.4",headers:["Asset","Software","Version","Exposure","Result"],next:"Verify installed versions and exposure with asset owners; review the vendor’s approved interim mitigation guidance and relevant logs. Track updates when a patch is released."},
 {id:"identity",title:"Reported credential exposure",short:"Dark web / breach feed",priority:"High",status:"warn",source:"Fictional, authorized exposure-intelligence provider",label:"LAB-BREACH-011",summary:"A hypothetical dark-web credential-exposure report names sam@org.example. No password, token or stolen data is collected or displayed. The report requires validation.",criteria:"Match the reported identity to authorized internal account records.",identity:"sam@org.example",headers:["Identity","Account state","Result"],next:"Validate the report and affected identity; review recent authentication activity and follow the organization’s approved account-protection procedure."},
 {id:"indicator",title:"Suspicious domain indicator",short:"Threat intelligence feed",priority:"Review",status:"info",source:"Fictional threat-intelligence advisory",label:"LAB-IOC-028",summary:"A synthetic threat report lists relay-verify.example as a suspicious domain. The indicator is an investigative lead, not verified evidence of a compromised device.",criteria:"Compare the exact normalized domain to recent DNS log records.",domain:"relay-verify.example",headers:["UTC","Host","DNS query","Result"],next:"Review the matched DNS event in context, including the responsible process, connection outcome and endpoint telemetry; validate indicator confidence and freshness."}
 ],
 inventory:[
 {name:"EDGE-01",product:"Northstar Access Gateway",version:"4.2.3",public:true,role:"Primary external access gateway; business-critical."},
 {name:"EDGE-02",product:"Northstar Access Gateway",version:"4.2.4",public:true,role:"Secondary external access gateway; business-critical."},
 {name:"EDGE-03",product:"Northstar Access Gateway",version:"4.2.0",public:false,role:"Internal gateway; no public route recorded."},
 {name:"EDGE-04",product:"Northstar Access Gateway",version:"4.1.9",public:false,role:"Internal lab gateway; recorded version falls outside the advisory’s stated affected range."},
 {name:"EDGE-05",product:"Northstar Access Gateway",version:null,public:true,role:"Version inventory is incomplete; verify the installed software before determining exposure."},
 {name:"WEB-01",product:"Northstar Web Server",version:"4.2.3",public:true,role:"Different product; identical version number alone is not an advisory match."}
 ],
 identities:[
 {name:"sam@org.example",state:"Active",detail:"Fictional account appears in the example breach report; an identity match does not establish that current credentials are valid or that the account was misused."},
 {name:"jordan@org.example",state:"Active",detail:"No direct match to the supplied exposure report. This assessment does not cover other breach reports."},
 {name:"alex@org.example",state:"Disabled",detail:"No direct match to the supplied exposure report."}
 ],
 dns:[
 {name:"09:12:03",host:"LAB-07",domain:"updates.org.example",detail:"Example routine DNS activity, no direct match to this threat indicator."},
 {name:"09:15:44",host:"LAB-07",domain:"relay-verify.example",detail:"Exact match to the fictional indicator. A DNS query alone does not establish a successful connection or compromise."},
 {name:"09:23:10",host:"LAB-08",domain:"portal.org.example",detail:"No direct match to this threat indicator."}
 ],
 qs:[
 {q:"Run the correlation. Which known-version systems should you validate most urgently for the emerging VPN advisory?",a:["WEB-01, because the version number looks similar","EDGE-01 and EDGE-02 — affected versions on internet-facing gateways","Only EDGE-04, because it has the oldest version","All systems have equal exposure"],correct:1,ex:"EDGE-01 and EDGE-02 match the affected product and inclusive version range, and both are internet-facing. EDGE-03 also matches and needs review. Check the unknown version on EDGE-05 rather than assuming it is safe."},
 {q:"The identity report and DNS advisory also produced matches. What can the platform conclude?",a:["Every matched system and account is definitely compromised","The identity report contains a working password","Both are relevant leads that require corroboration; a match is not proof of compromise","The reports can be ignored if no vulnerability scan finding exists"],correct:2,ex:"Account exposure and indicator matches can warrant investigation, but external reports can be incomplete or stale and DNS activity does not establish compromise. Validate against additional evidence and source confidence."},
 {q:"EDGE-05 has no recorded software version. How should the engine represent its exposure?",a:["Needs validation — the product matches, but the affected version is unknown","Not at risk because the version field is empty","Confirmed vulnerable because it is internet-facing","Remove it from the inventory"],correct:0,ex:"Missing inventory information is uncertainty, not a negative result. Confirm the installed version and current advisory details before determining exposure. Previously unknown vulnerabilities are not automatically discoverable by this demo."}
 ]
},
{
 id:"osint-basics",icon:"OSINT",title:"OSINT fundamentals",sub:"DNS · certificates · RDAP",category:"Open-source intelligence",time:"3–4 min",
 description:"A fictional vendor uses vendor.example, but two other support-related domain names appear during public-source research. Filter the sample records, compare evidence from different sources, and determine which relationship is best supported.",
 why:"I use publicly available infrastructure and vendor information to support threat intelligence research. This exercise shows how an analyst can gather context, corroborate evidence, and report uncertainty without accessing private accounts or scanning real systems.",
 evidenceTitle:"Public-record explorer · fictional vendor",type:"osint",source:["ICANN: Registration Data Lookup","https://lookup.icann.org/en/faq"],source2:["Certificate Transparency: Public logs","https://certificate.transparency.dev/logs/"],
 headers:["Record source","Domain","Observation"],
 rows:[
 {c:["WEB-01 · Official site","vendor.example","Public help page links to support.vendor.example"],source:"web",d:"A fictional official vendor help page explicitly links to support.vendor.example. This is stronger corroboration of the intended vendor support service than a technical resemblance alone. An official link can still change or be compromised; verify freshness and context."},
 {c:["DNS-01 · A record","vendor.example","203.0.113.42"],source:"dns",d:"The sample DNS A record maps the vendor domain to a documentation-only IPv4 address. An A record associates a hostname with an address; it does not independently identify who controls every service at that address."},
 {c:["DNS-02 · A record","vendor-help.example","203.0.113.42"],source:"dns",d:"The similar-looking domain shares the vendor's example IP. Shared hosting, reverse proxies, or cloud infrastructure may serve unrelated parties; this overlap is a weak signal and does not establish ownership."},
 {c:["DNS-03 · A record","support.vendor.example","198.51.100.24"],source:"dns",d:"The vendor's support subdomain has a different documentation-only IP. Different hosting addresses do not rule out a relationship."},
 {c:["CT-01 · Certificate log","support.vendor.example","SANs: vendor.example, support.vendor.example"],source:"cert",d:"A fictional certificate transparency record lists both domain names as Subject Alternative Names (SANs). This supports the observed relationship alongside the official site link. It is not independent proof of legal ownership."},
 {c:["CT-02 · Certificate log","vendor-help.example","SAN: vendor-help.example"],source:"cert",d:"This certificate lists only vendor-help.example. A certificate can establish certain facts about domain validation and issuance, but its presence does not prove that a site is trusted or malicious."},
 {c:["RDAP-01 · Registration","vendor.example","Created 2021; registrant details redacted"],source:"rdap",d:"Fictional registration record. RDAP (Registration Data Access Protocol) provides registration information. Some registrant information may be redacted; the registration age does not establish whether the website is legitimate."},
 {c:["RDAP-02 · Registration","vendor-help.example","Created recently; registrant details redacted"],source:"rdap",d:"A recent registration and a similar-looking name may warrant review when combined with other evidence, but neither is proof of malicious intent. Corroborate with reliable sources and state the uncertainty."}
 ],
 qs:[
 {q:"Which domain is most strongly supported as the vendor's intended support service?",a:["vendor-help.example, because its DNS address is identical","support.vendor.example, because the official help page links to it and certificate evidence corroborates the relationship","Any domain that starts with vendor","All domains that have certificates"],correct:1,ex:"The direct official reference and corroborating certificate information make support.vendor.example the strongest lead. Shared hosting or similar names alone do not prove organizational control."},
 {q:"The vendor and vendor-help.example share an IP. What does that establish?",a:["They are definitely operated by the same organization","vendor-help.example is definitely malicious","They share an observed infrastructure address; more context is needed","The IP address proves an active compromise"],correct:2,ex:"Many unrelated domains can share an infrastructure address. Document the observation, then look for independent supporting evidence and alternative explanations."},
 {q:"What is the most appropriate next step for vendor-help.example?",a:["Report that it is malicious because its registration is recent","Contact unrelated private individuals to investigate ownership","Treat the domain as trusted because it has HTTPS","Corroborate with official vendor information and additional public records; document sources, dates, and confidence"],correct:3,ex:"Good OSINT separates observable facts from hypotheses. Stay within authorized, public sources; explain what the records show, limitations, and what needs verification before making a decision."}
 ]
},
{
 id:"nist",icon:"GRC",title:"NIST risk & controls",sub:"CSF 2.0 · RMF",category:"Governance & risk",time:"4–5 min",
 description:"Explore two distinct NIST frameworks: the Cybersecurity Framework (CSF) organizes cybersecurity outcomes, while the Risk Management Framework (RMF) describes a risk management process for systems.",
 why:"During my internship, I helped develop security policies, procedures and system security plans aligned with the NIST RMF.",
 evidenceTitle:"Framework explorer",type:"nist",source:["NIST CSF 2.0","https://www.nist.gov/cyberframework"],source2:["NIST Risk Management Framework","https://csrc.nist.gov/Projects/risk-management/fisma-background"],
 refs:{
 csf:[
 ["GV","Govern","Establish and oversee cybersecurity risk strategy, policy, roles and expectations."],
 ["ID","Identify","Understand assets, dependencies, risks and improvement opportunities."],
 ["PR","Protect","Apply safeguards to help manage cybersecurity risk."],
 ["DE","Detect","Find and analyze potential cybersecurity events or compromises."],
 ["RS","Respond","Take action on detected cybersecurity incidents."],
 ["RC","Recover","Restore affected assets and operations after an incident."]
 ],
 rmf:[
 ["1","Prepare","Establish context, roles, priorities and other prerequisites for managing security and privacy risks."],
 ["2","Categorize","Determine potential impact based on the information and system being protected."],
 ["3","Select","Choose and tailor appropriate controls based on requirements and risk."],
 ["4","Implement","Put selected controls into practice and document how they are implemented."],
 ["5","Assess","Evaluate whether controls are implemented correctly and achieving intended outcomes."],
 ["6","Authorize","An authorized official makes a risk-based decision about operation."],
 ["7","Monitor","Continuously evaluate controls, changes and risk over time."]
 ]},
 qs:[
 {q:"Reviewing suspicious authentication events most directly supports which CSF 2.0 function?",a:["Govern","Detect","Recover","Protect"],correct:1,ex:"Detect focuses on finding and analyzing potential cybersecurity attacks and compromises. Security monitoring and event analysis directly support this function."},
 {q:"Which CSF function is responsible for cybersecurity policy, oversight and risk strategy?",a:["Respond","Identify","Govern","Recover"],correct:2,ex:"Govern addresses the organization’s risk management strategy, policy and oversight. CSF 2.0 has six functions, not five."},
 {q:"Which RMF step evaluates whether implemented controls operate as intended?",a:["Assess","Categorize","Prepare","Authorize"],correct:0,ex:"Assess evaluates control implementation and effectiveness. Authorization is a separate risk-based decision by an authorized official."},
 {q:"Which RMF step supports ongoing review of controls and changing risks after authorization?",a:["Select","Categorize","Implement","Monitor"],correct:3,ex:"Monitor is ongoing, not a one-time activity. The RMF steps can be revisited as needed over the system life cycle."}
 ]
},
{
 id:"incident",icon:"IR",title:"Incident response decisions",sub:"Triage · containment · recovery",category:"Incident response",time:"3–4 min",
 description:"A fictional compromised account has been confirmed through multiple sources. Review the case timeline and decide what containment and recovery actions should be taken under an approved incident plan.",
 why:"I help develop incident response and disaster recovery plans; preparation, escalation and verification matter as much as the technical investigation.",
 evidenceTitle:"Incident case timeline · IR-LAB-042",type:"incident",source:["NIST SP 800-61 Rev. 3","https://csrc.nist.gov/pubs/sp/800/61/r3/final"],
 headers:["UTC","Milestone","Evidence","State"],
 rows:[
 {c:["08:15","Identity alert","Unusual successful session",["Triage","warn"]],d:"Cloud activity flagged. Compare user baseline, authentication details and associated activity."},
 {c:["08:28","User verification","User confirms sign-in was not theirs",["Corroborated","warn"]],d:"The user reports they did not initiate the sign-in. This adds independent corroboration."},
 {c:["08:35","Incident declared","Unauthorized access confirmed",["Confirmed","bad"]],d:"The fictional response lead confirms unauthorized activity and invokes the applicable incident plan. Escalation and coordinated authorized containment are needed."},
 {c:["08:42","Case evidence","Relevant logs preserved",["Documented","good"]],d:"Case records retain relevant evidence and decision history. Preservation does not replace containment."},
 {c:["Pending","Recovery validation","Review planned",["Pending","info"]],d:"Re-establish trusted access only after agreed corrective measures, then monitor for recurrence and document lessons learned."}
 ],
 qs:[
 {q:"What should happen after the incident is confirmed and the plan is invoked?",a:["Coordinate approved containment, such as revoking affected sessions, while preserving evidence","Immediately delete all case records","Wait until next month’s review","Publish account identifiers online"],correct:0,ex:"Coordinated containment reduces further harm while evidence preservation supports incident analysis. Follow approval and communication procedures."},
 {q:"When is it appropriate to return affected access to normal operation?",a:["As soon as the first alert disappears","Before verifying that the compromise is resolved","After corrective measures are validated and recovery criteria are met","When the original user asks, regardless of risk"],correct:2,ex:"Recovery should follow validation that the affected access is trusted again, with appropriate monitoring and defined acceptance criteria."},
 {q:"What improves future incident readiness?",a:["Avoid discussing incidents to save time","Capture lessons learned and update detections, procedures and recovery plans","Treat documentation as unnecessary","Measure only the number of tickets closed"],correct:1,ex:"Review what happened, what worked and what needs improvement. Feed lessons into detection, risk management, plans, training and recovery practices."}
 ]
},
{
 id:"web",icon:"WEB",title:"Web access-control review",sub:"Authorized bug bounty testing",category:"Application security",time:"3–4 min",
 description:"In a fictional application, compare the expected behavior of two authorized test accounts accessing synthetic records. This is a read-only mock; no real network requests are sent.",
 why:"Within bug bounty program scope, I use Burp Suite to inspect application and API behavior and report security issues responsibly.",
 evidenceTitle:"Access-control test matrix · mock application",type:"web",source:["OWASP: Insecure Direct Object Reference","https://owasp.org/www-community/attacks/Insecure_Direct_Object_Reference"],
 headers:["Test account","Requested record","Expected","Observed"],
 rows:[
 {c:["Account A","A · own record",["Allowed","good"],["200 · Allowed","good"]],d:"Account A owns record A. Both policy and observed behavior allow access.",account:"A"},
 {c:["Account A","B · other record",["Denied","info"],["200 · Allowed","bad"]],d:"Account A is not authorized to access record B, yet the synthetic response exposes its contents. This violates object-level authorization.",account:"A"},
 {c:["Account B","A · other record",["Denied","info"],["403 · Denied","good"]],d:"Account B is not authorized for record A, and the simulated server denies access as expected.",account:"B"},
 {c:["Account B","B · own record",["Allowed","good"],["200 · Allowed","good"]],d:"Account B owns record B, and access is correctly permitted.",account:"B"}
 ],
 qs:[
 {q:"Which result indicates a potential insecure direct object reference (IDOR)?",a:["Account B is denied Account A’s record","Account A receives data from Account B’s private record","Account A can read its own authorized record","Account B is allowed its own record"],correct:1,ex:"The first account should not be authorized to read the other account’s record. Allowing access suggests missing or ineffective object-level authorization."},
 {q:"What is the most appropriate design fix?",a:["Hide the record identifier from the screen only","Change the color of the record link","Rely exclusively on front-end checks","Enforce authorization for each requested object on the server"],correct:3,ex:"The server must enforce access rules for the authenticated user and the requested object. Client-side visibility controls are not authorization."},
 {q:"What does responsible reporting look like within the authorized program?",a:["Use minimal evidence from authorized test accounts, explain impact and expected behavior, and follow disclosure rules","Collect unrelated users’ private data for scale","Test out-of-scope systems to see whether the problem spreads","Post private tokens in a public issue"],correct:0,ex:"Stay in the program’s authorized scope, minimize collection, use test data where possible, redact sensitive material and follow responsible disclosure rules."}
 ]
}
];

const $ = s => document.querySelector(s);
const escapeHtml = v => String(v).replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"})[c]);
const total = lessons.reduce((n,l)=>n+l.qs.length,0);
const storageKey = "cw-analyst-lab-v3";
let solved = {};
try { const saved = JSON.parse(localStorage.getItem(storageKey)||"{}"); if(saved && typeof saved==="object") solved=saved; }catch(_){}
const keyFor=(lesson,index)=>lesson.id+":"+index;
const isSolved=(lesson,index)=>solved[keyFor(lesson,index)]===true;
let lessonIndex=0, questionIndex=0, selected=null, checked=null;
let evidenceState = {filter:"all", queryPreset:"all", sort:false, detail:null, framework:"csf", threatFeed:"vulnerability", correlationRan:false};
let questionMemory = {};
const navEl=$("#lesson-nav"),workspace=$("#lab-workspace");
const current=()=>lessons[lessonIndex];
const completedFor=l=>l.qs.filter((_,i)=>isSolved(l,i)).length;
function save(){try{localStorage.setItem(storageKey,JSON.stringify(solved))}catch(_){}}
function progress(){
 const n=lessons.reduce((sum,l)=>sum+completedFor(l),0),pct=Math.round(n/total*100);
 $("#total-lessons").textContent=lessons.length;$("#total-questions").textContent=total;
 $("#progress-label").textContent=n+" / "+total+" solved";
 $("#progress-pct").textContent=pct+"%";
 $("#progress-bar").style.width=pct+"%";
 $("#lab-progress").setAttribute("aria-valuemax",total);$("#lab-progress").setAttribute("aria-valuenow",n);
 return n;
}
function renderSidebar(){
 navEl.innerHTML=lessons.map((l,i)=>{
  const n=completedFor(l);
  return '<button type="button" class="lesson-tab '+(i===lessonIndex?"active ":"")+(n===l.qs.length?"done":"")+'" data-lesson="'+i+'" '+(i===lessonIndex?'aria-current="true"':'')+'><span class="lesson-icon" aria-hidden="true">'+l.icon+'</span><span><span class="tab-title">'+escapeHtml(l.title)+'</span><span class="tab-sub">'+escapeHtml(l.sub)+'</span></span><span class="tab-count" aria-label="'+n+' of '+l.qs.length+' solved">'+(n===l.qs.length?"✓":n+"/"+l.qs.length)+'</span></button>';
 }).join("");
 progress();
}
function remember(){
 questionMemory[keyFor(current(),questionIndex)]={selected,checked};
}
function loadQuestionMemory(){
 const q=current().qs[questionIndex],m=questionMemory[keyFor(current(),questionIndex)];
 if(isSolved(current(),questionIndex)){selected=q.correct;checked="correct";}
 else if(m){selected=m.selected;checked=m.checked;}
 else{selected=null;checked=null;}
}
function selectLesson(i, focus=false){
 if(i<0||i>=lessons.length)return;
 remember();
 lessonIndex=i;questionIndex=0;
 const firstUnsolved=current().qs.findIndex((_,j)=>!isSolved(current(),j));
 if(firstUnsolved>=0) questionIndex=firstUnsolved;
 evidenceState={filter:"all",queryPreset:"all",sort:false,detail:null,framework:"csf",threatFeed:"vulnerability",correlationRan:false};
 loadQuestionMemory();renderAll();
 if(focus) navEl.querySelector('[data-lesson="'+i+'"]').focus({preventScroll:true});
}
function setQuestion(index,focus=true){
 const l=current(); if(index<0||index>=l.qs.length)return;
 remember();questionIndex=index;loadQuestionMemory();renderQuestion();
 if(focus) $("#question-heading").focus({preventScroll:true});
}
function renderAll(){
 const l=current();
 renderSidebar();
 workspace.innerHTML='<div id="lab-completion"></div><div class="lesson-header"><div><p class="mono">'+escapeHtml(l.category)+'</p><h3 id="lesson-heading" tabindex="-1">'+escapeHtml(l.title)+'</h3></div><span class="time-pill">'+escapeHtml(l.time)+'</span></div>'+
 '<p class="lesson-description">'+escapeHtml(l.description)+'</p><div class="why"><b>'+(l.type==="exposure"?"Project concept":"In my work")+'</b><span>'+escapeHtml(l.why)+'</span></div>'+
 '<div id="evidence-panel"></div><div id="question-panel"></div>';
 renderEvidence();renderQuestion();renderCompletion();
}
function renderCompletion(){
 const n=progress();
 $("#lab-completion").innerHTML=n===total?'<div class="complete-banner"><b>All '+total+' decisions solved.</b> You have completed all '+lessons.length+' fictional analyst scenarios. Revisit any investigation to review the reasoning.</div>':"";
}
function controls(items,label="View"){
 return '<div class="evidence-control"><span class="control-label">'+escapeHtml(label)+'</span>'+items.map(([value,name,active])=>'<button type="button" class="chip-button '+(active?'active':'')+'" data-filter="'+escapeHtml(value)+'" aria-pressed="'+Boolean(active)+'">'+escapeHtml(name)+'</button>').join("")+'</div>';
}
function cell(value){return Array.isArray(value)?'<span class="status '+escapeHtml(value[1])+'">'+escapeHtml(value[0])+'</span>':escapeHtml(value)}
function evidenceDetail(text){return '<div class="evidence-detail" id="evidence-detail" aria-live="polite">'+text+'</div>'}
function sourceLine(l){
 const s=[l.source,l.source2,l.source3,l.source4].filter(Boolean).map(a=>'<a href="'+escapeHtml(a[1])+'" target="_blank" rel="noopener noreferrer">'+escapeHtml(a[0])+' ↗</a>');
 return '<div class="source-line">Learn more: '+s.join(" · ")+'</div>';
}
function renderTable(l){
 let rows=l.rows.map((row,index)=>({...row,index}));
 if(l.type==="signin"&&evidenceState.filter==="failed")rows=rows.filter(r=>r.result!=="0");
 if(l.type==="endpoint"&&evidenceState.filter!=="all")rows=rows.filter(r=>r.host===evidenceState.filter);
 if(l.type==="vuln"&&evidenceState.filter==="public")rows=rows.filter(r=>r.exposure==="public");
 if(l.type==="vuln"&&evidenceState.sort)rows.sort((a,b)=>b.cvss-a.cvss);
 if(l.type==="web"&&evidenceState.filter!=="all")rows=rows.filter(r=>r.account===evidenceState.filter);
 if(l.type==="osint"&&evidenceState.filter!=="all")rows=rows.filter(r=>r.source===evidenceState.filter);
 let top="";
 if(l.type==="signin"){
  top=controls([["all","All events",evidenceState.queryPreset==="all"],["failed","Failures only",evidenceState.queryPreset==="failed"]],"KQL preset")+
   '<div class="query-box"><pre>SigninLogs\n'+(evidenceState.queryPreset==="failed"?'| where ResultType != "0"\n':'')+'| project TimeGenerated, UserPrincipalName, IPAddress, ResultType, ConditionalAccessStatus</pre><button type="button" id="run-query" data-run="true">Run query</button></div>';
 }
 if(l.type==="endpoint")top=controls([["all","All events",evidenceState.filter==="all"],["user","User process chain",evidenceState.filter==="user"],["maintenance","Maintenance chain",evidenceState.filter==="maintenance"]],"Filter");
 if(l.type==="vuln")top=controls([["all","All assets",evidenceState.filter==="all"],["public","Internet-facing",evidenceState.filter==="public"],["sort",evidenceState.sort?"CVSS ↓":"Sort by CVSS",evidenceState.sort]],"View");
 if(l.type==="web")top=controls([["all","Compare both",evidenceState.filter==="all"],["A","Account A",evidenceState.filter==="A"],["B","Account B",evidenceState.filter==="B"]],"Test identity");
 if(l.type==="osint"){
  top=controls([["all","All records",evidenceState.filter==="all"],["web","Official site",evidenceState.filter==="web"],["dns","DNS",evidenceState.filter==="dns"],["cert","Certificates",evidenceState.filter==="cert"],["rdap","Registration",evidenceState.filter==="rdap"]],"Source");
  const hints={all:"Compare several independent public sources before drawing a conclusion.",web:"Official public information can directly support a relationship; check the source and freshness.",dns:"DNS records show how a name resolves, not necessarily who operates all infrastructure.",cert:"Certificate transparency logs provide issuance records and domain names, not definitive ownership or trust.",rdap:"Registration records can provide domain dates and registrar information; some details may be redacted."};
  top+='<div class="osint-source-hint"><strong>What to look for:</strong> '+escapeHtml(hints[evidenceState.filter]||hints.all)+'</div>';
 }
 if(evidenceState.detail!==null&&!rows.some(r=>r.index===evidenceState.detail))evidenceState.detail=null;
 const table='<div class="table-scroll" tabindex="0" role="region" aria-label="Scrollable '+escapeHtml(l.evidenceTitle)+'"><table class="evidence-table"><thead><tr>'+l.headers.map(h=>'<th scope="col">'+escapeHtml(h)+'</th>').join("")+'</tr></thead><tbody>'+
 rows.map(r=>'<tr data-row="'+r.index+'" class="'+(evidenceState.detail===r.index?"selected":"")+'">'+r.c.map((c,i)=>i===0?'<td><button type="button" class="row-selector" data-evidence="'+r.index+'" aria-label="Inspect '+escapeHtml(c)+'">'+cell(c)+'</button></td>':'<td>'+cell(c)+'</td>').join("")+'</tr>').join("")+'</tbody></table></div>';
 let description=evidenceState.detail===null?'<span class="eyebrow-inline">'+rows.length+' records</span>Select any row to inspect the contextual evidence.':'<span class="eyebrow-inline">Evidence detail</span>'+escapeHtml(l.rows[evidenceState.detail].d);
 if(l.type==="signin"&&evidenceState.detail===null)description+=' <span style="color:var(--faint)">Results: '+(evidenceState.filter==="failed"?"failures only":"all events")+' · Run the selected preset to update.</span>';
 if(l.type==="vuln")description+=' <span style="color:var(--faint)">*Illustrative CVSS values; not actual plugin or advisory results.</span>';
 return top+table+evidenceDetail(description);
}
// A small, deterministic correlation engine for fictional, authorized sample data.
// It deliberately distinguishes a potential match from a confirmed compromise.
function normalizeIndicator(value){return String(value??"").trim().toLowerCase().replace(/\.$/,"")}
function parseVersion(value){
 if(typeof value!=="string"||!/^\d+\.\d+\.\d+$/.test(value.trim()))return null;
 const parts=value.trim().split(".").map(Number);
 return parts.every(Number.isSafeInteger)?parts:null;
}
function compareVersions(a,b){
 const av=parseVersion(a),bv=parseVersion(b);if(!av||!bv)return null;
 for(let i=0;i<3;i++){if(av[i]!==bv[i])return av[i]<bv[i]?-1:1}
 return 0;
}
function exposureRecords(l,feed){
 if(feed.id==="vulnerability")return l.inventory.map((record,index)=>({record,index,c:[record.name,record.product,record.version||"Unknown",record.public?"Internet-facing":"Internal"],d:record.role}));
 if(feed.id==="identity")return l.identities.map((record,index)=>({record,index,c:[record.name,record.state],d:record.detail}));
 return l.dns.map((record,index)=>({record,index,c:[record.name,record.host,record.domain],d:record.detail}));
}
function correlateThreat(l,feed){
 return exposureRecords(l,feed).map(row=>{
  const r=row.record;let kind="miss",status=["No direct match","info"],reason="";
  if(feed.id==="vulnerability"){
   if(normalizeIndicator(r.product)!==normalizeIndicator(feed.product)){
    status=["Different product","info"];reason="Advisory product does not match this record. A matching version number alone is not sufficient.";
   }else{
    const lower=compareVersions(r.version,feed.min),upper=compareVersions(r.version,feed.max);
    if(lower===null||upper===null){
     kind="unknown";status=["Needs validation","warn"];reason="Product matches, but the recorded version cannot be evaluated. Confirm the installed version; do not assume it is unaffected.";
    }else if(lower>=0&&upper<=0){
     kind="match";status=r.public?["Match · exposed","bad"]:["Match · internal","warn"];
     reason="The product and version match the advisory’s affected range. "+(r.public?"Internet exposure raises urgency. ":"Internal exposure still requires assessment. ")+"This is potential exposure, not proof of exploitation.";
    }else{
     status=["Outside range","info"];reason="The recorded version is outside the stated affected range. This does not establish safety from other threats.";
    }
   }
  }else if(feed.id==="identity"){
   if(normalizeIndicator(r.name)===normalizeIndicator(feed.identity)){kind="match";status=["Exposure lead","warn"];reason="Reported identity matches an account in this sample inventory. The report does not prove access or current credential validity.";}
   else{reason="The identity does not directly match the fictional breach report. Other reports are outside this comparison.";}
  }else if(feed.id==="indicator"){
   if(normalizeIndicator(r.domain)===normalizeIndicator(feed.domain)){kind="match";status=["Indicator match","warn"];reason="The observed DNS query matches the source indicator. Investigate event context before drawing conclusions about compromise.";}
   else{reason="No exact domain match to this report in the selected sample record.";}
  }
  return {...row,kind,status,reason};
 });
}
function runExposureCorrelation(l){
 const results={};
 l.feeds.forEach(feed=>{results[feed.id]=correlateThreat(l,feed)});
 return results;
}
function renderExposure(l){
 const feed=l.feeds.find(f=>f.id===evidenceState.threatFeed)||l.feeds[0];
 const ran=evidenceState.correlationRan===true;
 const data=ran?evidenceState.correlations[feed.id]:exposureRecords(l,feed).map(r=>({...r,kind:"pending",status:["Not checked","info"],reason:"Run the correlation to compare this record with the selected intelligence report."}));
 const feeds='<div class="fusion-feed-grid">'+l.feeds.map(f=>'<button type="button" class="fusion-feed '+(feed.id===f.id?'active':'')+'" data-filter="'+escapeHtml(f.id)+'" aria-pressed="'+(feed.id===f.id)+'"><span class="fusion-feed-type">'+escapeHtml(f.short)+'</span><strong>'+escapeHtml(f.title)+'</strong><span class="status '+escapeHtml(f.status)+'">'+escapeHtml(f.priority)+'</span></button>').join("")+'</div>';
 const advisory='<div class="fusion-advisory"><div class="fusion-advisory-meta"><span class="mono">'+escapeHtml(feed.label)+'</span><span>'+escapeHtml(feed.source)+'</span></div><p>'+escapeHtml(feed.summary)+'</p><div class="fusion-criterion"><strong>Comparison:</strong> '+escapeHtml(feed.criteria)+'</div></div>';
 const run='<div class="fusion-run"><div><strong>Correlate against the sample environment</strong><p>Three external reports · '+(l.inventory.length+l.identities.length+l.dns.length)+' internal records</p></div><button type="button" id="run-correlation" data-correlate class="btn primary"><span aria-hidden="true">↻</span> '+(ran?"Run again":"Run all correlations")+'</button></div>';
 let summary="";
 if(ran){
  const results=evidenceState.correlations;
  const matches=id=>results[id].filter(r=>r.kind==="match").length;
  const unknown=results.vulnerability.filter(r=>r.kind==="unknown").length;
  const tiles=[["Asset matches",matches("vulnerability"),"danger"],["Identity leads",matches("identity"),"warning"],["Log matches",matches("indicator"),"warning"],["Needs validation",unknown,"uncertain"]];
  summary='<div class="fusion-results" role="status" aria-live="polite"><div class="fusion-results-heading"><span class="fusion-pulse-dot"></span><strong>Correlation complete</strong><span>Results across all three reports</span></div><div class="fusion-summary-grid">'+tiles.map(([label,value,color])=>'<div class="fusion-stat '+color+'"><span>'+escapeHtml(label)+'</span><b>'+value+'</b></div>').join("")+'</div></div>';
 }
 const table='<div class="table-scroll" tabindex="0" role="region" aria-label="Scrollable internal record comparison"><table class="evidence-table fusion-table"><thead><tr>'+feed.headers.map(h=>'<th scope="col">'+escapeHtml(h)+'</th>').join("")+'</tr></thead><tbody>'+data.map(row=>'<tr data-row="'+row.index+'" class="'+(evidenceState.detail===row.index?'selected ':'')+(ran&&row.kind==="match"?'fusion-matched':ran&&row.kind==="unknown"?'fusion-unknown':'')+'">'+row.c.map((c,i)=>i===0?'<td><button type="button" class="row-selector" data-evidence="'+row.index+'" aria-label="Inspect '+escapeHtml(c)+'">'+cell(c)+'</button></td>':'<td>'+cell(c)+'</td>').join("")+'<td>'+cell(row.status)+'</td></tr>').join("")+'</tbody></table></div>';
 const matchCount=data.filter(r=>r.kind==="match").length,unknownCount=data.filter(r=>r.kind==="unknown").length;
 const detail=evidenceState.detail!==null&&data[evidenceState.detail]?'<span class="eyebrow-inline">Record detail</span>'+escapeHtml(data[evidenceState.detail].d)+' '+escapeHtml(data[evidenceState.detail].reason):ran?'<span class="eyebrow-inline">Selected report</span>'+matchCount+' match'+(matchCount===1?"":"es")+' · '+unknownCount+' need'+(unknownCount===1?"s":"")+' validation. Select a record to inspect the reasoning. A non-match is not proof of safety.':'<span class="eyebrow-inline">Ready to compare</span>Run the correlation to see which records match. Select any report to review its criteria.';
 const next=ran?'<div class="fusion-next"><strong>Recommended next step</strong><p>'+escapeHtml(feed.next)+'</p></div>':"";
 return '<div class="fusion-panel"><p class="fusion-panel-label">External intelligence reports</p>'+feeds+advisory+run+summary+'</div>'+table+evidenceDetail(detail)+next;
}
function renderReference(l){
 const framework=evidenceState.framework,refs=l.refs[framework];
 return controls([["csf","CSF 2.0 · Functions",framework==="csf"],["rmf","RMF · Steps",framework==="rmf"]],"Framework")+
 '<div class="reference-grid">'+refs.map((r,i)=>'<button type="button" data-evidence="'+i+'" class="reference-card '+(evidenceState.detail===i?"active":"")+'"><span>'+escapeHtml(r[0])+'</span>'+escapeHtml(r[1])+'</button>').join("")+'</div>'+
 evidenceDetail(evidenceState.detail===null?'<span class="eyebrow-inline">Reference</span>Select a framework element to learn what it means.':'<strong>'+escapeHtml(refs[evidenceState.detail][1])+'</strong> — '+escapeHtml(refs[evidenceState.detail][2]));
}
function renderEvidence(){
 const l=current(),html=l.type==="exposure"?renderExposure(l):l.type==="nist"?renderReference(l):renderTable(l);
 $("#evidence-panel").innerHTML='<section class="evidence '+(l.type==="osint"?"osint-evidence":"")+'" aria-label="Investigation evidence"><div class="evidence-head"><strong>'+escapeHtml(l.evidenceTitle)+'</strong><span>READ-ONLY TRAINING</span></div>'+html+sourceLine(l)+'</section>';
}
function renderQuestion(focusChoice=false){
 const l=current(),q=l.qs[questionIndex],done=isSolved(l,questionIndex),feedback=checked?'<div class="answer-feedback '+(checked==="wrong"?"wrong":"")+'" role="status"><strong>'+(checked==="correct"?"Correct — well reasoned.":"Not quite. Think about the evidence and try again.")+'</strong>'+escapeHtml(q.ex)+'</div>':"";
 const ready=l.type!=="exposure"||evidenceState.correlationRan;
 const finalQuestion=questionIndex===l.qs.length-1;
 const nextLabel=finalQuestion?(lessonIndex===lessons.length-1?"Next investigation ↻":"Next investigation →"):"Next question →";
 $("#question-panel").innerHTML='<section class="question-area" aria-labelledby="question-heading"><div class="question-meta"><strong>Decision '+(questionIndex+1)+' of '+l.qs.length+'</strong><div class="question-progress" aria-label="Question navigation">'+l.qs.map((_,i)=>'<button type="button" data-question="'+i+'" class="'+(isSolved(l,i)?"checked ":"")+(i===questionIndex?"current":"")+'" aria-label="Question '+(i+1)+(isSolved(l,i)?", solved":"")+'" '+(i===questionIndex?'aria-current="step"':'')+'></button>').join("")+'</div></div>'+
 '<h4 class="question-title" id="question-heading" tabindex="-1">'+escapeHtml(q.q)+'</h4><div class="options" role="group" aria-label="Choose an answer">'+
 q.a.map((a,i)=>{
  let cls=(selected===i?"selected ":"")+(checked==="correct"&&i===q.correct?"correct":checked==="wrong"&&selected===i?"wrong":"");
  return '<button type="button" class="option-btn '+cls+'" data-answer="'+i+'" aria-pressed="'+(selected===i)+'" '+(done?'aria-disabled="true"':'')+'><span class="option-letter" aria-hidden="true">'+String.fromCharCode(65+i)+'</span><span>'+escapeHtml(a)+'</span></button>';
 }).join("")+'</div>'+feedback+(!ready?'<p class="fusion-check-note">Run all correlations above to unlock answer checking.</p>':"")+
 '<div class="question-actions"><div class="nav-steps"><button type="button" class="btn primary" data-check '+(selected===null||done||checked==="wrong"||!ready?'disabled':'')+'>'+(done?"✓ Solved":checked==="wrong"?"Choose another answer":"Check answer")+'</button><button type="button" class="btn secondary" data-next>'+nextLabel+'</button></div><div class="nav-steps"><button type="button" class="btn secondary" data-prev '+(questionIndex===0?'disabled':'')+' aria-label="Previous question">← Previous</button></div></div></section>';
 if(focusChoice&&selected!==null)$("#question-panel [data-answer='"+selected+"']").focus({preventScroll:true});
 renderCompletion();
}
navEl.addEventListener("click",e=>{
 const b=e.target.closest("[data-lesson]");if(!b)return;
 selectLesson(Number(b.dataset.lesson),true);
});
workspace.addEventListener("click",e=>{
 const button=e.target.closest("button");
 if(button){
  if(button.hasAttribute("data-answer")){
   if(isSolved(current(),questionIndex))return;
   selected=Number(button.dataset.answer);checked=null;remember();renderQuestion(true);return;
  }
  if(button.hasAttribute("data-check")){
   if(selected===null||button.disabled||(current().type==="exposure"&&!evidenceState.correlationRan))return;
   const l=current(),q=l.qs[questionIndex];
   checked=selected===q.correct?"correct":"wrong";
   if(checked==="correct"){solved[keyFor(l,questionIndex)]=true;save();renderSidebar();}
   remember();renderQuestion();
   const focusTarget=$("#question-panel .answer-feedback");if(focusTarget){focusTarget.tabIndex=-1;focusTarget.focus({preventScroll:true});}
   return;
  }
  if(button.hasAttribute("data-next")){
   if(questionIndex<current().qs.length-1)setQuestion(questionIndex+1);
   else{selectLesson((lessonIndex+1)%lessons.length);$("#lesson-heading").focus({preventScroll:true});}
   return;
  }
  if(button.hasAttribute("data-prev")){setQuestion(questionIndex-1);return;}
  if(button.hasAttribute("data-question")){setQuestion(Number(button.dataset.question));return;}
  if(button.hasAttribute("data-filter")){
   const l=current(),val=button.dataset.filter;
   if(l.type==="exposure"){evidenceState.threatFeed=val;evidenceState.detail=null;}
   else if(l.type==="nist"){evidenceState.framework=val;evidenceState.detail=null;}
   else if(l.type==="signin"){evidenceState.queryPreset=val;}
   else if(val==="sort"){evidenceState.sort=!evidenceState.sort;}
   else{evidenceState.filter=val;evidenceState.detail=null;}
   renderEvidence();
   const newButton=$("#evidence-panel [data-filter='"+val+"']");if(newButton)newButton.focus({preventScroll:true});
   return;
  }
  if(button.hasAttribute("data-correlate")){
   if(current().type!=="exposure")return;
   evidenceState.correlations=runExposureCorrelation(current());evidenceState.correlationRan=true;evidenceState.detail=null;renderEvidence();renderQuestion();$("#run-correlation").focus({preventScroll:true});return;
  }
  if(button.hasAttribute("data-run")){
   evidenceState.filter=evidenceState.queryPreset;evidenceState.detail=null;renderEvidence();$("#run-query").focus({preventScroll:true});return;
  }
  if(button.hasAttribute("data-evidence")){
   evidenceState.detail=Number(button.dataset.evidence);renderEvidence();
   const focus=$("#evidence-panel [data-evidence='"+evidenceState.detail+"']");if(focus)focus.focus({preventScroll:true});return;
  }
 }
 const row=e.target.closest("tr[data-row]");if(row){evidenceState.detail=Number(row.dataset.row);renderEvidence();}
});
$("#reset-progress").addEventListener("click",()=>{
 if(!Object.keys(solved).length&&!Object.keys(questionMemory).length)return;
 if(!window.confirm("Reset all lab answers and completion progress on this browser?"))return;
 solved={};questionMemory={};save();lessonIndex=0;questionIndex=0;selected=null;checked=null;evidenceState={filter:"all",queryPreset:"all",sort:false,detail:null,framework:"csf",threatFeed:"vulnerability",correlationRan:false};renderAll();
});
document.querySelectorAll("[data-launch]").forEach(a=>a.addEventListener("click",()=>{
 const i=lessons.findIndex(l=>l.id===a.dataset.launch);if(i>=0)selectLesson(i);
}));
const menu=$(".menu-toggle"),navLinks=$("#nav-links");
menu.addEventListener("click",()=>{const open=menu.getAttribute("aria-expanded")==="true";menu.setAttribute("aria-expanded",String(!open));navLinks.classList.toggle("open",!open)});
navLinks.querySelectorAll("a").forEach(a=>a.addEventListener("click",()=>{menu.setAttribute("aria-expanded","false");navLinks.classList.remove("open")}));
if("IntersectionObserver" in window){
 const links=[...navLinks.querySelectorAll("a")];
 const obs=new IntersectionObserver(entries=>entries.forEach(entry=>{if(entry.isIntersecting){links.forEach(a=>a.classList.toggle("active",a.hash==="#"+entry.target.id));}}),{rootMargin:"-18% 0px -58% 0px"});
 document.querySelectorAll("main section[id]").forEach(s=>obs.observe(s));
}
$("#year").textContent=new Date().getFullYear();
renderAll();

// Procedural globe: simplified geographic outlines, spherical projection, and illustrative links.
// No network data is fetched; the city connections are an artistic visualization.
const landPolys=[
 [[-168,65],[-155,71],[-140,70],[-125,73],[-95,74],[-79,72],[-64,66],[-57,53],[-67,45],[-73,42],[-81,27],[-96,20],[-87,18],[-84,9],[-78,8],[-82,15],[-91,19],[-103,22],[-114,28],[-119,35],[-124,44],[-132,53],[-145,58],[-160,60],[-168,65]],
 [[-83,10],[-74,12],[-60,8],[-51,2],[-35,-6],[-39,-15],[-48,-25],[-54,-35],[-64,-45],[-68,-55],[-73,-50],[-74,-39],[-80,-20],[-81,-8],[-76,2],[-83,10]],
 [[-74,59],[-58,61],[-43,60],[-23,70],[-19,78],[-35,83],[-59,81],[-73,73],[-74,59]],
 [[-10,36],[-9,43],[-1,48],[6,50],[13,58],[22,61],[31,69],[43,68],[52,72],[75,74],[97,78],[122,73],[144,72],[168,67],[179,61],[162,56],[154,50],[142,45],[137,39],[129,39],[125,27],[120,22],[111,18],[106,8],[99,8],[97,18],[88,22],[80,8],[74,18],[68,23],[58,25],[52,15],[44,13],[43,23],[38,30],[34,34],[27,35],[23,39],[18,40],[12,44],[6,44],[0,42],[-8,36]],
 [[-17,35],[-4,36],[9,37],[32,31],[43,12],[51,11],[43,-2],[39,-15],[33,-25],[27,-34],[17,-34],[13,-22],[9,-10],[7,5],[-5,5],[-14,10],[-17,23],[-17,35]],
 [[112,-11],[128,-13],[137,-12],[144,-17],[153,-25],[151,-38],[139,-39],[127,-33],[115,-34],[113,-23],[112,-11]],
 [[166,-34],[179,-38],[174,-47],[166,-46],[172,-40]],
 [[47,-13],[51,-18],[49,-25],[44,-25],[43,-17]],
 [[-10,51],[-8,58],[-3,59],[1,52],[-3,50],[-10,51]],
 [[129,31],[140,36],[145,44],[141,46],[135,38],[130,33]],
 [[95,5],[105,-5],[117,-8],[128,-7],[141,-6],[146,-3],[138,2],[120,3],[106,3],[95,5]],
 [[119,20],[125,17],[126,7],[122,6],[119,14]],
 [[-180,62],[-170,65],[-170,70],[-180,72]],
 [[-180,-65],[-120,-72],[-60,-73],[0,-70],[60,-68],[120,-67],[180,-65],[180,-90],[-180,-90]],
 [[-108,75],[-98,82],[-86,83],[-75,77],[-83,73],[-98,74]],
 [[18,56],[27,70],[30,72],[16,72],[9,63],[11,57]]
];
function insidePoly(lon,lat,poly){let inside=false;for(let i=0,j=poly.length-1;i<poly.length;j=i++){const [xi,yi]=poly[i],[xj,yj]=poly[j];if(((yi>lat)!==(yj>lat))&&lon<(xj-xi)*(lat-yi)/(yj-yi)+xi)inside=!inside}return inside}
const rad=Math.PI/180, land=[];
for(let lat=-78;lat<=82;lat+=1.7){
 const step=1.7/Math.max(.31,Math.cos(lat*rad));
 for(let lon=-180;lon<=180;lon+=step){
  if(landPolys.some(p=>insidePoly(lon,lat,p)))land.push([lon*rad,lat*rad]);
 }
}
const cities=[
 {n:"NYC",lon:-74,lat:40.7},{n:"LON",lon:-.12,lat:51.5},{n:"SFO",lon:-122.4,lat:37.8},
 {n:"SAO",lon:-46.6,lat:-23.5},{n:"FRA",lon:8.7,lat:50.1},{n:"JNB",lon:28,lat:-26.2},
 {n:"DXB",lon:55.3,lat:25.2},{n:"SIN",lon:103.8,lat:1.35},{n:"TYO",lon:139.7,lat:35.7},
 {n:"SYD",lon:151.2,lat:-33.9},{n:"YYZ",lon:-79.4,lat:43.7},{n:"MEX",lon:-99.1,lat:19.4},
 {n:"LOS",lon:3.4,lat:6.5}
];
const connections=[[0,1],[0,2],[0,3],[1,4],[4,6],[4,5],[3,5],[6,7],[7,8],[7,9],[10,1],[11,3],[12,4],[12,5],[2,8]];
function vec(lon,lat){lon*=rad;lat*=rad;return [Math.cos(lat)*Math.cos(lon),Math.cos(lat)*Math.sin(lon),Math.sin(lat)]}
function arcPoint(a,b,t){const va=vec(a.lon,a.lat),vb=vec(b.lon,b.lat),ang=Math.acos(Math.max(-1,Math.min(1,va.reduce((v,x,i)=>v+x*vb[i],0)))),den=Math.sin(ang)||1;const av=Math.sin((1-t)*ang)/den,bv=Math.sin(t*ang)/den,x=va[0]*av+vb[0]*bv,y=va[1]*av+vb[1]*bv,z=va[2]*av+vb[2]*bv;return [Math.atan2(y,x),Math.atan2(z,Math.hypot(x,y)),1+Math.sin(t*Math.PI)*.105];}
const arcPaths=connections.map(([a,b])=>Array.from({length:51},(_,i)=>arcPoint(cities[a],cities[b],i/50)));
const globe=$("#globe"),ctx=globe.getContext("2d");
const rm=window.matchMedia("(prefers-reduced-motion: reduce)");
let paused=rm.matches,visible=true,dragging=false,lonCenter=-27*rad,tilt=13*rad,lastMs=0,lastPaint=0,lastX=0,lastY=0,clock=0,frame=0,gw=0,gh=0,scale=1;
const globeButton=$("#globe-toggle");
function syncGlobeButton(){globeButton.textContent=paused?"▷ Play":"Ⅱ Pause";globeButton.setAttribute("aria-pressed",String(paused));}
syncGlobeButton();
function resizeCanvas(canvas){
 const rect=canvas.getBoundingClientRect();const d=Math.min(window.devicePixelRatio||1,2);
 const w=Math.max(1,Math.round(rect.width*d)),h=Math.max(1,Math.round(rect.height*d));
 if(canvas.width!==w||canvas.height!==h){canvas.width=w;canvas.height=h}
 return {w:Math.max(1,rect.width),h:Math.max(1,rect.height),d};
}
function globeResize(){const s=resizeCanvas(globe);gw=s.w;gh=s.h;scale=s.d;drawGlobe(clock);}
function seed(n){let a=Math.sin(n*127.1+31.7)*43758.5453123;return a-Math.floor(a)}
const stars=Array.from({length:230},(_,i)=>[seed(i*3+1),seed(i*3+2),.12+seed(i*3+3)*.6]);
function drawGlobe(time){
 if(!ctx||!gw||!gh)return;
 ctx.setTransform(scale,0,0,scale,0,0);ctx.clearRect(0,0,gw,gh);
 const cx=gw*.51,cy=gh*.52,r=Math.min(gw,gh)*.407;
 const project=(lon,lat,m=1)=>{
  const lo=lon-lonCenter,co=Math.cos(lat),si=Math.sin(lat),cl=Math.cos(lo),sl=Math.sin(lo);
  const x=co*sl, y=si*Math.cos(tilt)-co*cl*Math.sin(tilt),z=si*Math.sin(tilt)+co*cl*Math.cos(tilt);
  return {x:cx+x*r*m,y:cy-y*r*m,z};
 };
 const glow=ctx.createRadialGradient(cx,cy,r*.6,cx,cy,r*1.3);glow.addColorStop(0,"rgba(20,85,97,0)");glow.addColorStop(.62,"rgba(38,168,171,.095)");glow.addColorStop(1,"rgba(38,168,171,0)");
 ctx.fillStyle=glow;ctx.fillRect(0,0,gw,gh);
 for(const [x,y,o] of stars){const sx=x*gw,sy=y*gh,dis=Math.hypot(sx-cx,sy-cy);if(dis<r*.98)continue;ctx.fillStyle="rgba(110,187,200,"+(o*.28)+")";ctx.beginPath();ctx.arc(sx,sy,o*.8+.15,0,Math.PI*2);ctx.fill()}
 // Fine orbital guides outside the globe.
 ctx.strokeStyle="rgba(92,203,194,.12)";ctx.lineWidth=.7;ctx.setLineDash([2,7]);
 ctx.beginPath();ctx.ellipse(cx,cy,r*1.17,r*1.055,-.28,0,Math.PI*2);ctx.stroke();
 ctx.beginPath();ctx.ellipse(cx,cy,r*1.08,r*1.15,.38,0,Math.PI*2);ctx.stroke();ctx.setLineDash([]);
 // Ocean shading and atmosphere.
 const ocean=ctx.createRadialGradient(cx-r*.25,cy-r*.32,r*.08,cx,cy,r);
 ocean.addColorStop(0,"#17394a");ocean.addColorStop(.48,"#0c2433");ocean.addColorStop(.84,"#0b1b28");ocean.addColorStop(1,"#103e50");
 ctx.save();ctx.beginPath();ctx.arc(cx,cy,r,0,Math.PI*2);ctx.clip();ctx.fillStyle=ocean;ctx.fillRect(cx-r,cy-r,r*2,r*2);
 function drawGeoLine(arr,style,width){
  ctx.strokeStyle=style;ctx.lineWidth=width;ctx.beginPath();let started=false;
  for(const e of arr){const p=project(e[0],e[1],e[2]||1);if(p.z>=0.014){if(started)ctx.lineTo(p.x,p.y);else{ctx.moveTo(p.x,p.y);started=true}}else started=false}ctx.stroke();
 }
 for(let lat=-75;lat<=75;lat+=15){const arr=[];for(let l=-180;l<=180;l+=4)arr.push([l*rad,lat*rad]);drawGeoLine(arr,"rgba(121,189,224,.115)",.65)}
 for(let l=-180;l<180;l+=15){const arr=[];for(let lat=-90;lat<=90;lat+=3)arr.push([l*rad,lat*rad]);drawGeoLine(arr,"rgba(121,189,224,.12)",.65)}
 for(const [lon,lat] of land){const p=project(lon,lat);if(p.z<=.01)continue;const mix=(Math.sin(lon+lonCenter)+1)/2,alpha=.18+p.z*.68;ctx.fillStyle="rgba("+Math.round(62+40*mix)+","+Math.round(153+67*mix)+","+Math.round(214+20*mix)+","+alpha+")";const size=Math.max(.65,r*.0064)*(0.77+.33*p.z);ctx.beginPath();ctx.arc(p.x,p.y,size,0,Math.PI*2);ctx.fill()}
 ctx.restore();
 // Atmospheric edge.
 ctx.beginPath();ctx.arc(cx,cy,r,0,Math.PI*2);ctx.strokeStyle="rgba(109,217,230,.53)";ctx.lineWidth=1.05;ctx.shadowColor="#40bcca";ctx.shadowBlur=12;ctx.stroke();ctx.shadowBlur=0;
 // Great-circle connections and moving light points.
 arcPaths.forEach((arc,i)=>{
  const path=arc.map(p=>project(...p));ctx.beginPath();let started=false;let vis=false;
  for(const p of path){if(p.z>.02){if(started)ctx.lineTo(p.x,p.y);else{ctx.moveTo(p.x,p.y);started=true}vis=true}else started=false;}if(!vis)return;
  ctx.strokeStyle=i%3===0?"rgba(119,248,213,.64)":"rgba(103,176,229,.41)";ctx.lineWidth=i%3===0?1.1:.7;ctx.stroke();
  const t=(time*.00016*(1+(i%4)*.18)+i*.173)%1,p=project(...arcPoint(cities[connections[i][0]],cities[connections[i][1]],t));
  if(p.z>.04){ctx.fillStyle=i%3===0?"#8dffe0":"#a3dbff";ctx.shadowColor=ctx.fillStyle;ctx.shadowBlur=10;ctx.beginPath();ctx.arc(p.x,p.y,1.55,0,Math.PI*2);ctx.fill();ctx.shadowBlur=0}
 });
 const labels=[];
 cities.forEach((city,i)=>{
  const p=project(city.lon*rad,city.lat*rad);if(p.z<.055)return;
  const primary=i===0||i===1||i===7||i===8||i===3;const color=primary?"#9dffe6":"#8acbff";
  const g=ctx.createRadialGradient(p.x,p.y,0,p.x,p.y,primary?14:8);g.addColorStop(0,color);g.addColorStop(.25,primary?"rgba(114,244,218,.5)":"rgba(128,190,255,.28)");g.addColorStop(1,"rgba(72,209,207,0)");
  ctx.fillStyle=g;ctx.beginPath();ctx.arc(p.x,p.y,primary?14:8,0,Math.PI*2);ctx.fill();ctx.fillStyle=color;ctx.beginPath();ctx.arc(p.x,p.y,primary?3:1.8,0,Math.PI*2);ctx.fill();
  if(primary&&p.z>.21&&r>100){let lx=p.x+(i===0?-43:9),ly=p.y-23;lx=Math.max(2,Math.min(gw-31,lx));ly=Math.max(0,ly);if(!labels.some(p=>Math.abs(p[0]-lx)<39&&Math.abs(p[1]-ly)<20)){labels.push([lx,ly]);ctx.fillStyle="rgba(7,22,31,.93)";ctx.fillRect(lx,ly,28,16);ctx.strokeStyle="rgba(108,231,215,.48)";ctx.lineWidth=.65;ctx.strokeRect(lx,ly,28,16);ctx.fillStyle=color;ctx.font="600 9px ui-monospace,monospace";ctx.textBaseline="middle";ctx.textAlign="center";ctx.fillText(city.n,lx+14,ly+8.5)}}
 });
}
function tick(ms){
 frame=0;if(paused||!visible){lastMs=0;return}
 if(lastMs){const diff=Math.min(ms-lastMs,50);if(!dragging)lonCenter+=diff*.000025;clock+=diff}
 lastMs=ms;
 if(ms-lastPaint>=30){drawGlobe(clock);lastPaint=ms}
 frame=requestAnimationFrame(tick)
}
function schedule(){if(!frame&&!paused&&visible)frame=requestAnimationFrame(tick)}
globeButton.addEventListener("click",()=>{paused=!paused;syncGlobeButton();lastMs=0;if(paused&&frame){cancelAnimationFrame(frame);frame=0}drawGlobe(clock);schedule()});
globe.addEventListener("pointerdown",e=>{dragging=true;lastX=e.clientX;lastY=e.clientY;try{globe.setPointerCapture(e.pointerId)}catch(_){}});
globe.addEventListener("pointermove",e=>{if(!dragging)return;const dx=e.clientX-lastX,dy=e.clientY-lastY;lonCenter-=dx*.006;tilt=Math.max(-.85,Math.min(.85,tilt+dy*.0035));lastX=e.clientX;lastY=e.clientY;drawGlobe(clock)});
["pointerup","pointercancel","lostpointercapture"].forEach(type=>globe.addEventListener(type,()=>dragging=false));
if("IntersectionObserver" in window){new IntersectionObserver(es=>{visible=es[0].isIntersecting;if(visible)schedule();else if(frame){cancelAnimationFrame(frame);frame=0;lastMs=0}},{rootMargin:"80px"}).observe(globe)}
if(rm.addEventListener)rm.addEventListener("change",e=>{paused=e.matches;syncGlobeButton();if(paused&&frame){cancelAnimationFrame(frame);frame=0}drawGlobe(clock);schedule()});
if("ResizeObserver" in window){new ResizeObserver(globeResize).observe(globe);}else window.addEventListener("resize",globeResize);
globeResize();schedule();

// Original, lightweight canvas illustrations for the two project cards.
function paintProject(canvas,kind){
 const g=canvas.getContext("2d"),{w,h,d}=resizeCanvas(canvas);if(!g)return;g.setTransform(d,0,0,d,0,0);
 const purple=kind==="fusion",base=purple?"#ad9bf1":"#81cbfa";
 const grad=g.createRadialGradient(w*.5,h*.52,0,w*.5,h*.52,w*.54);grad.addColorStop(0,purple?"#33284d":"#153b56");grad.addColorStop(1,"#0c1722");g.fillStyle=grad;g.fillRect(0,0,w,h);
 g.fillStyle=purple?"#9184bc32":"#87bcd633";for(let x=10;x<w;x+=15)for(let y=8;y<h;y+=15){g.beginPath();g.arc(x,y,.65,0,Math.PI*2);g.fill()}
 const centerX=w*.5,centerY=h*.5,s=Math.min(w/420,h/170);
 if(purple){
  g.save();g.translate(centerX,centerY);g.scale(s,s);
  // Three intelligence reports → one correlation engine → three internal record categories.
  const left=[[-188,-58,"ADVISORY"],[-188,-16,"BREACH"],[-188,26,"INDICATOR"]];
  const right=[[112,-58,"ASSETS"],[112,-16,"IDENTITIES"],[112,26,"LOGS"]];
  function tile(x,y,label,col,side){
   g.shadowColor=col;g.shadowBlur=5;g.fillStyle="#192938";g.strokeStyle=col;g.lineWidth=.9;
   g.beginPath();if(g.roundRect)g.roundRect(x,y,77,32,5);else g.rect(x,y,77,32);g.fill();g.stroke();g.shadowBlur=0;
   g.fillStyle=col;g.beginPath();g.arc(x+(side==="left"?8:69),y+16,2.6,0,Math.PI*2);g.fill();
   g.font="600 9px ui-monospace,monospace";g.textAlign="center";g.textBaseline="middle";g.fillStyle="#e1e8fa";g.fillText(label,x+38.5,y+16);
  }
  left.forEach(([x,y],i)=>{
   g.strokeStyle=i===0?"#c4b3fc":"#9c8fce9c";g.lineWidth=i===0?1.8:1.1;g.beginPath();g.moveTo(x+77,y+16);g.bezierCurveTo(-71,y+16,-72,-4,-40,0);g.stroke();
  });
  right.forEach(([x,y],i)=>{
   g.strokeStyle=i===0?"#7cffe1":"#af9af1a6";g.lineWidth=i===0?1.9:1.1;g.beginPath();g.moveTo(40,0);g.bezierCurveTo(72,-4,78,y+16,x,y+16);g.stroke();
  });
  left.forEach(([x,y,label])=>tile(x,y,label,"#b5a0f2","left"));
  right.forEach(([x,y,label],i)=>tile(x,y,label,i===0?"#79f2d5":"#a894ec","right"));
  g.strokeStyle="#b6a0fb";g.lineWidth=1;g.setLineDash([3,5]);g.beginPath();g.arc(0,0,52,0,Math.PI*2);g.stroke();g.setLineDash([]);
  const middle=g.createRadialGradient(-12,-14,3,0,0,44);middle.addColorStop(0,"#354b5d");middle.addColorStop(1,"#1a2237");g.fillStyle=middle;g.strokeStyle="#c7b5ff";g.shadowColor="#9b80e8";g.shadowBlur=18;g.lineWidth=1.5;g.beginPath();g.arc(0,0,40,0,Math.PI*2);g.fill();g.stroke();g.shadowBlur=0;
  g.strokeStyle="#8dffe5";g.lineWidth=2;g.lineCap="round";g.lineJoin="round";g.beginPath();g.moveTo(-13,-8);g.lineTo(-4,2);g.lineTo(13,-15);g.moveTo(-11,9);g.lineTo(11,9);g.stroke();
  g.fillStyle="#d8f9f3";g.font="600 9px ui-monospace,monospace";g.textAlign="center";g.textBaseline="middle";g.fillText("CORRELATE",0,23);g.restore();
 }else{
  const panels=[[-16,11],[-8,5],[0,0]];
  g.save();g.translate(centerX,centerY);g.scale(s,s);
  for(const [i,[x,y]] of panels.entries()){g.fillStyle=i===2?"#14354d":"#203c5360";g.strokeStyle=i===2?"#8bc7e7":"#6598b6aa";g.lineWidth=1.15;g.beginPath();if(g.roundRect)g.roundRect(-95+x,-50+y,180,96,8);else g.rect(-95+x,-50+y,180,96);g.fill();g.stroke();}
  g.strokeStyle="#669bb5";g.beginPath();g.moveTo(-95,-29);g.lineTo(85,-29);g.stroke();g.fillStyle="#a4d6f4";for(let i=0;i<3;i++)g.fillRect(-84+i*7,-41,3,3);
  g.strokeStyle="#9ddcff";g.lineWidth=3.2;g.lineCap="round";g.lineJoin="round";g.beginPath();g.moveTo(-34,-9);g.lineTo(-48,3);g.lineTo(-34,15);g.moveTo(-4,-14);g.lineTo(-17,21);g.moveTo(10,-9);g.lineTo(24,3);g.lineTo(10,15);g.stroke();
  g.shadowColor="#69b5e9";g.shadowBlur=15;g.fillStyle="#234b69";g.strokeStyle="#a1d9fa";g.lineWidth=1.5;g.beginPath();g.moveTo(78,-20);g.lineTo(121,-4);g.lineTo(119,22);g.quadraticCurveTo(113,47,78,58);g.quadraticCurveTo(43,47,37,22);g.lineTo(35,-4);g.closePath();g.fill();g.stroke();g.shadowBlur=0;g.strokeStyle="#b1ebff";g.lineWidth=4;g.beginPath();g.moveTo(64,19);g.lineTo(75,30);g.lineTo(94,11);g.stroke();
  g.restore();
 }
}
const artCanvases=[[$("#web-art"),"web"],[$("#fusion-art"),"fusion"]];
function paintArts(){artCanvases.forEach(([c,k])=>paintProject(c,k))}
paintArts();if("ResizeObserver" in window){const observer=new ResizeObserver(paintArts);artCanvases.forEach(([c])=>observer.observe(c))}else window.addEventListener("resize",paintArts);

// One-time, restrained scroll motion; native content is never hidden if this fails.
function enablePageMotion(){
 if(window.matchMedia("(prefers-reduced-motion: reduce)").matches||!("IntersectionObserver" in window))return;
 const selectors=".section-head, .work-card, .work-bridge, .lab-shell, .project-card, .timeline-item, .skill, .cert, .education-row";
 const targets=[...document.querySelectorAll(selectors)];
 const observer=new IntersectionObserver(entries=>{
  for(const entry of entries){
   if(!entry.isIntersecting)continue;
   entry.target.classList.add("motion-in");
   observer.unobserve(entry.target);
  }
 },{threshold:.045,rootMargin:"0px 0px -16px 0px"});
 targets.forEach((target,index)=>{
  if(target.matches(".work-card, .project-card, .skill, .cert"))target.style.setProperty("--reveal-delay",(index%3)*42+"ms");
  observer.observe(target);
 });
}
enablePageMotion();

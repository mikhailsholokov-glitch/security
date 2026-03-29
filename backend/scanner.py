import asyncio
import time
import socket
import ssl
import subprocess
import json
import os
import shutil
from urllib.parse import urlparse
import nmap
import httpx
from database import AsyncSessionLocal
import models
from sqlalchemy.future import select
from Wappalyzer import Wappalyzer, WebPage
from bs4 import BeautifulSoup
import dns.resolver
import whois
from urllib.parse import urljoin

async def log_to_db(scan_id: str, message: str, progress: int = None):
    try:
        async with AsyncSessionLocal() as db:
            new_log = models.Log(scan_id=scan_id, message=message)
            db.add(new_log)
            if progress is not None:
                result = await db.execute(select(models.Scan).where(models.Scan.id == scan_id))
                scan = result.scalar_one_or_none()
                if scan:
                    scan.progress = progress
            await db.commit()
    except Exception as e:
        print(f"DB Log Error: {e}")

async def add_vuln_to_db(scan_id: str, title: str, severity: str, description: str, solution: str):
    try:
        async with AsyncSessionLocal() as db:
            new_vuln = models.Vulnerability(
                scan_id=scan_id, 
                title=title, 
                severity=severity, 
                description=description, 
                solution=solution
            )
            db.add(new_vuln)
            await db.commit()
    except Exception as e:
        print(f"DB Vuln Error: {e}")

async def finish_scan(scan_id: str, status: str):
    try:
        async with AsyncSessionLocal() as db:
            result = await db.execute(select(models.Scan).where(models.Scan.id == scan_id))
            scan = result.scalar_one_or_none()
            if scan:
                scan.progress = 100
                scan.status = status
            await db.commit()
    except Exception as e:
        print(f"DB Finish Error: {e}")

async def check_cves_for_service(scan_id: str, service: str, version: str):
    if not service or not version or service == 'unknown':
        return
        
    await log_to_db(scan_id, f"Checking NVD for known vulnerabilities affecting {service} {version}...")
    keyword = f"{service} {version}"
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={keyword}&resultsPerPage=3"
    
    try:
        async with httpx.AsyncClient(timeout=10.0, verify=False) as client:
            res = await client.get(url)
            if res.status_code == 200:
                data = res.json()
                vuls = data.get("vulnerabilities", [])
                if vuls:
                    await log_to_db(scan_id, f"Found {len(vuls)} CVE(s) for {service} {version} [VULNERABLE]")
                    for item in vuls:
                        cve = item.get("cve", {})
                        cve_id = cve.get("id", "Unknown CVE")
                        
                        desc_list = cve.get("descriptions", [])
                        desc = next((d['value'] for d in desc_list if d.get('lang') == 'en'), "No description provided.")
                        
                        metrics = cve.get("metrics", {})
                        severity = "Medium"
                        cvss_Data = metrics.get("cvssMetricV31", []) or metrics.get("cvssMetricV30", []) or metrics.get("cvssMetricV2", [])
                        if cvss_Data:
                            baseSeverity = cvss_Data[0].get("cvssData", {}).get("baseSeverity", "MEDIUM")
                            severity = baseSeverity.capitalize()
                            if severity == "Moderate": severity = "Medium"
                            if severity not in ["Critical", "High", "Medium", "Low"]:
                                severity = "Medium"
                        
                        await add_vuln_to_db(
                            scan_id,
                            title=f"{cve_id} in {service} {version}",
                            severity=severity,
                            description=desc,
                            solution="Patch or upgrade to the latest stable version immediately."
                        )
                else:
                    await log_to_db(scan_id, f"No known CVEs found for {service} {version} [SAFE]")
            else:
                await log_to_db(scan_id, f"NVD API returned {res.status_code}. Skipping CVE check.")
    except Exception as e:
        await log_to_db(scan_id, f"NVD API request failed: {str(e)}")

def _nmap_worker(target: str) -> dict:
    nm = nmap.PortScanner()
    nm.scan(hosts=target, arguments='-sV -sC -T4 --open -p 1-1000')
    result = {}
    for host in nm.all_hosts():
        result[host] = nm[host]
    return result

async def do_api_discovery(scan_id, base_url):
    paths = ['/api', '/api/v1', '/api/v2', '/graphql', '/rest', '/swagger', '/swagger.json', '/openapi.json', '/api-docs', '/admin', '/administrator', '/dashboard']
    await log_to_db(scan_id, "Starting API Endpoint Discovery...")
    await asyncio.sleep(1)
    
    async with httpx.AsyncClient(verify=False, timeout=5.0) as client:
        for path in paths:
            url = f"{base_url}{path}"
            try:
                res = await client.get(url)
                if res.status_code == 200:
                    await log_to_db(scan_id, f"Discovered accessible endpoint: {path} [WARNING]")
                    await add_vuln_to_db(
                        scan_id,
                        title=f"Exposed Endpoint: {path}",
                        severity="Medium",
                        description=f"The endpoint {path} is publicly accessible and returned 200 OK.",
                        solution="Restrict access to administrative and API documentation endpoints."
                    )
                elif res.status_code >= 500:
                    await log_to_db(scan_id, f"Endpoint {path} returns server error (Status {res.status_code}) [VULNERABLE]")
                    await add_vuln_to_db(
                        scan_id,
                        title=f"Server Error Information Leak: {path}",
                        severity="Low",
                        description=f"Endpoint {path} returned {res.status_code}, potentially leaking internal details.",
                        solution="Implement generic error handling."
                    )
            except Exception:
                pass
        
        try:
            res = await client.get(base_url)
            for header in ['Server', 'X-Powered-By', 'X-AspNet-Version']:
                if header in res.headers:
                    val = res.headers[header]
                    await log_to_db(scan_id, f"Server Banner Disclosure: {header}: {val} [WARNING]")
                    await add_vuln_to_db(
                        scan_id,
                        title=f"Server Information Disclosure ({header})",
                        severity="Low",
                        description=f"HTTP header {header} reveals technology stack details: {val}.",
                        solution=f"Remove or obfuscate the {header} header."
                    )
        except Exception:
            pass

async def do_user_info_probe(scan_id, base_url):
    paths = ['/users', '/me', '/profile', '/api/users', '/.env', '/.git/config', '/backup.sql']
    await log_to_db(scan_id, "Starting Sensitive File and User Data Probe...")
    await asyncio.sleep(1)
    
    async with httpx.AsyncClient(verify=False, timeout=5.0) as client:
        for path in paths:
            url = f"{base_url}{path}"
            try:
                res = await client.get(url)
                if res.status_code == 200:
                    text_lower = res.text.lower()
                    if path.startswith('/.'):
                        await log_to_db(scan_id, f"Sensitive file exposed: {path} [VULNERABLE]")
                        await add_vuln_to_db(
                            scan_id,
                            title=f"Sensitive File Exposure: {path}",
                            severity="Critical",
                            description=f"A sensitive file ({path}) is accessible.",
                            solution="Block access to hidden files and backup archives."
                        )
                    else:
                        if 'email' in text_lower or 'password' in text_lower or 'token' in text_lower:
                            await log_to_db(scan_id, f"Potential PII exposure at {path} [VULNERABLE]")
                            await add_vuln_to_db(
                                scan_id,
                                title=f"Sensitive Data Exposure at {path}",
                                severity="High",
                                description=f"Endpoint {path} appears to return sensitive user attributes without authentication.",
                                solution="Enforce strong authentication."
                            )
            except Exception:
                pass

async def do_injection_probe(scan_id, base_url):
    await log_to_db(scan_id, "Starting Injection & Fuzzing Probes (SQLi, XSS, Path Traversal)...")
    await asyncio.sleep(1)
    
    payloads = {
        "SQL Injection": {
            "path": "/?id=1' OR 1=1--",
            "indicators": ["syntax error", "mysql_fetch", "ORA-", "PostgreSQL query failed"]
        },
        "Reflected XSS": {
            "path": "/?q=<script>alert(1)</script>",
            "indicators": ["<script>alert(1)</script>"]
        },
        "Path Traversal": {
            "path": "/?file=../../../../etc/passwd",
            "indicators": ["root:x:0:0:"]
        },
        "SSRF": {
            "path": "/?url=http://169.254.169.254/latest/meta-data/",
            "indicators": ["ami-id", "instance-id"]
        }
    }
    
    async with httpx.AsyncClient(verify=False, timeout=5.0) as client:
        for category, test in payloads.items():
            url = f"{base_url}{test['path']}"
            try:
                res = await client.get(url)
                text = res.text.lower()
                for indicator in test['indicators']:
                    if indicator.lower() in text:
                        await log_to_db(scan_id, f"Potential {category} vulnerability detected! [VULNERABLE]")
                        await add_vuln_to_db(
                            scan_id,
                            title=f"{category} Vulnerability",
                            severity="Critical",
                            description=f"Target endpoint reflects execution or sensitive data when injected with: {test['path']}.",
                            solution="Implement strict input validation and parameterized queries."
                        )
                        break
            except Exception:
                pass

async def do_auth_cors_check(scan_id, base_url):
    await log_to_db(scan_id, "Analyzing Security Headers, CORS, and Authentication...")
    await asyncio.sleep(1)
    
    try:
        async with httpx.AsyncClient(verify=False, timeout=5.0) as client:
            headers = {'Origin': 'https://evil.com'}
            res = await client.options(base_url, headers=headers)
            cors_origin = res.headers.get('Access-Control-Allow-Origin', '')
            
            if cors_origin == '*' or cors_origin == 'https://evil.com':
                await log_to_db(scan_id, "Weak CORS policy detected [VULNERABLE]")
                await add_vuln_to_db(
                    scan_id,
                    title="Insecure CORS Policy",
                    severity="High",
                    description=f"The application returns permissive CORS headers: Allow-Origin: {cors_origin}.",
                    solution="Restrict CORS policy to trusted origins."
                )
            
            req = await client.get(base_url)
            security_headers = ['X-Frame-Options', 'Content-Security-Policy', 'Strict-Transport-Security', 'X-Content-Type-Options']
            missing_headers = [h for h in security_headers if h not in req.headers]
            
            if missing_headers:
                await log_to_db(scan_id, f"Missing Security Headers: {', '.join(missing_headers)} [WARNING]")
                await add_vuln_to_db(
                    scan_id,
                    title="Missing Security Headers",
                    severity="Medium",
                    description=f"The server is missing the following HTTP security headers: {', '.join(missing_headers)}",
                    solution="Implement modern security headers to prevent XSS and clickjacking."
                )
            
            if 'set-cookie' in req.headers:
                cookie_str = req.headers['set-cookie'].lower()
                if 'httponly' not in cookie_str or 'secure' not in cookie_str:
                    await log_to_db(scan_id, "Insecure Cookie Flags Detected [WARNING]")
                    await add_vuln_to_db(
                        scan_id,
                        title="Insecure Cookie Configuration",
                        severity="Medium",
                        description="Cookies are set without HttpOnly or Secure flags.",
                        solution="Set the HttpOnly and Secure flags on all sensitive cookies."
                    )
    except Exception:
        pass

async def do_tech_fingerprint(scan_id: str, base_url: str):
    await log_to_db(scan_id, "Starting Technology Fingerprinting (Wappalyzer)...")
    await asyncio.sleep(1)
    
    try:
        def _run_wappalyzer():
            wappalyzer = Wappalyzer.latest()
            webpage = WebPage.new_from_url(base_url, verify=False)
            return wappalyzer.analyze(webpage)
            
        loop = asyncio.get_event_loop()
        techs = await loop.run_in_executor(None, _run_wappalyzer)
        
        if techs:
            tech_list = ", ".join(techs)
            await log_to_db(scan_id, f"Technologies discovered: {tech_list}")
            await add_vuln_to_db(
                scan_id,
                title="Technology Stack Fingerprinting",
                severity="Info",
                description=f"The following technologies are actively used by the application: {tech_list}.",
                solution="Ensure all identified technologies are kept up-to-date and restrict verbose header leaks."
            )
        else:
            await log_to_db(scan_id, "No specific technologies identified.")
    except Exception as e:
        await log_to_db(scan_id, f"Wappalyzer fingerprinting failed: {str(e)}")


async def do_dns_osint_check(scan_id: str, target_domain: str):
    await log_to_db(scan_id, f"Starting DNS & OSINT check for {target_domain}...")
    await asyncio.sleep(1)
    
    # 1. WHOIS
    try:
        def _run_whois():
            return whois.whois(target_domain)
        loop = asyncio.get_event_loop()
        w = await loop.run_in_executor(None, _run_whois)
        
        if w.domain_name:
            emails = w.emails if w.emails else 'Hidden'
            if isinstance(emails, list):
                emails = emails[0]
            await log_to_db(scan_id, f"WHOIS data retrieved. Registered to: {emails} [INFO]")
    except Exception:
        pass
        
    # 2. DNS SPF/DMARC
    try:
        def _resolve_dns(qtype):
            answers = dns.resolver.resolve(target_domain, qtype)
            return [str(rdata) for rdata in answers]
            
        loop = asyncio.get_event_loop()
        txt_records = await loop.run_in_executor(None, _resolve_dns, 'TXT')
        
        spf_found = any("v=spf1" in r.lower() for r in txt_records)
        
        if not spf_found:
            await log_to_db(scan_id, "No SPF record found [WARNING]")
            await add_vuln_to_db(scan_id, "Missing SPF Record", "Low", "The domain lacks an SPF record, making it vulnerable to email spoofing.", "Configure an SPF TXT record for this domain.")
            
        try:
            dmarc_domain = f"_dmarc.{target_domain}"
            dmarc_records = await loop.run_in_executor(None, lambda: [str(r) for r in dns.resolver.resolve(dmarc_domain, 'TXT')])
            dmarc_found = any("v=DMARC1" in r.upper() for r in dmarc_records)
            if not dmarc_found:
                raise Exception("Not found")
        except Exception:
            await log_to_db(scan_id, "No DMARC record found [WARNING]")
            await add_vuln_to_db(scan_id, "Missing DMARC Record", "Low", "The domain lacks a DMARC record, allowing attackers to spoof emails effectively.", "Configure a DMARC policy for this domain.")
            
    except Exception as e:
         pass


async def do_crawler_fuzzer(scan_id: str, base_url: str):
    await log_to_db(scan_id, "Starting Web Crawler and Fuzzer...")
    await asyncio.sleep(1)
    
    links = set()
    forms = []
    
    try:
        async with httpx.AsyncClient(verify=False, timeout=5.0) as client:
            res = await client.get(base_url)
            soup = BeautifulSoup(res.text, 'html.parser')
            
            for a in soup.find_all('a', href=True):
                href = a.get('href', '')
                if href.startswith('/'):
                    links.add(urljoin(base_url, href))
                elif href.startswith(base_url):
                    links.add(href)
                    
            for form in soup.find_all('form'):
                action = form.get('action', '')
                method = form.get('method', 'get').lower()
                inputs = [i.get('name') for i in form.find_all('input') if i.get('name')]
                if inputs:
                    forms.append({'action': action, 'method': method, 'inputs': inputs})
                    
            await log_to_db(scan_id, f"Crawler found {len(links)} internal links and {len(forms)} forms.")
            
            if forms:
                form = forms[0]
                target_action = urljoin(base_url, form['action'])
                payload = "1' OR 1=1--"
                data = {inp: payload for inp in form['inputs']}
                
                await log_to_db(scan_id, f"Fuzzing form at {target_action} with SQLi payloads...")
                
                if form['method'] == 'post':
                    fuzzed_res = await client.post(target_action, data=data)
                else:
                    fuzzed_res = await client.get(target_action, params=data)
                    
                text_lower = fuzzed_res.text.lower()
                if any(ind in text_lower for ind in ["syntax error", "mysql_fetch", "ORA-", "postgresql query failed"]):
                    await add_vuln_to_db(scan_id, "Crawler Form SQL Injection", "Critical", f"Fuzzed form at {target_action} appears vulnerable.", "Sanitize inputs and use parameterized queries.")
                    
    except Exception as e:
        await log_to_db(scan_id, f"Crawler failed: {str(e)}")

async def run_nikto_scan(scan_id: str, clean_target: str):
    await log_to_db(scan_id, "Starting Nikto Web Scanner...")
    await asyncio.sleep(1)
    
    try:
        def _run_nikto():
            cmd = ["nikto", "-h", clean_target, "-Tuning", "123", "-maxtime", "60s"]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
            return result.stdout

        loop = asyncio.get_event_loop()
        output = await loop.run_in_executor(None, _run_nikto)
        
        lines = output.split('\n')
        vulns_found = 0
        for line in lines:
            if "+ OSVDB" in line or ("+" in line and "vulnerabilit" in line.lower()):
                await add_vuln_to_db(scan_id, "Nikto Finding", "Medium", line.strip(), "Review the specific finding and apply recommended security patches.")
                vulns_found += 1
                
        await log_to_db(scan_id, f"Nikto scan completed. Found {vulns_found} potential issues.")
    except Exception as e:
        await log_to_db(scan_id, f"Nikto scan failed or timed out: {str(e)}")


async def run_sslscan(scan_id: str, clean_target: str):
    await log_to_db(scan_id, "Starting SSLScan for detailed cipher analysis...")
    await asyncio.sleep(1)
    
    try:
        def _run_ssl():
            cmd = ["sslscan", "--no-colour", clean_target]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            return result.stdout
            
        loop = asyncio.get_event_loop()
        output = await loop.run_in_executor(None, _run_ssl)
        
        if "Heartbleed" in output and "vulnerable" in output.lower():
            await add_vuln_to_db(scan_id, "Heartbleed Vulnerability", "Critical", "The server is vulnerable to Heartbleed.", "Update OpenSSL immediately.")
            
        if "SSLv2" in output or "SSLv3" in output or "TLSv1.0" in output:
            await add_vuln_to_db(scan_id, "Weak SSL/TLS Protocols Enabled", "High", "The server supports obsolete protocols like SSLv2/v3 or TLSv1.0.", "Disable obsolete TLS versions.")
            
        await log_to_db(scan_id, "SSLScan completed successfully.")
    except Exception as e:
         await log_to_db(scan_id, f"SSLScan failed: {str(e)}")


async def run_nmap_scan(scan_id: str):
    start_time = time.time()
    
    target, platform = None, None
    async with AsyncSessionLocal() as db:
        result = await db.execute(select(models.Scan).where(models.Scan.id == scan_id))
        scan = result.scalar_one_or_none()
        if scan:
            target = scan.target
            platform = scan.platform
            
    if not target:
        return

    clean_target = target.replace('http://', '').replace('https://', '')
    if '/' in clean_target:
        clean_target = clean_target.split('/')[0]

    await log_to_db(scan_id, f"Initializing {platform.upper()} security scan engine...", progress=5)
    await log_to_db(scan_id, f"Target lock acquired on: {clean_target}")
    await log_to_db(scan_id, f"Starting reconnaissance phase...")

    await asyncio.sleep(1)

    # Nmap scan
    await log_to_db(scan_id, "Running Nmap advanced port & service scan (-sV -sC)...")
    loop = asyncio.get_event_loop()
    try:
        nmap_result = await loop.run_in_executor(None, _nmap_worker, clean_target)
        await log_to_db(scan_id, "Nmap scan completed successfully.")
    except Exception as e:
        await log_to_db(scan_id, f"Nmap error: {str(e)}. Falling back to secondary techniques.")
        nmap_result = {}

    await log_to_db(scan_id, "Analyzing scan data and querying CVE databases...", progress=30)
    await asyncio.sleep(1)

    open_ports = []

    for host, host_data in nmap_result.items():
        if 'tcp' in host_data:
            for port, port_data in host_data['tcp'].items():
                state = port_data.get('state', '')
                service = port_data.get('name', 'unknown')
                version = port_data.get('version', '')
                
                if state == 'open':
                    open_ports.append(port)
                    await log_to_db(scan_id, f"Open port found: {port}/tcp ({service} {version}) [OPEN]")
                    
                    if port == 21:
                        await add_vuln_to_db(scan_id, "FTP Service Exposed", "High", "FTP transmits data in plaintext.", "Disable FTP, use SFTP.")
                    elif port == 23:
                        await add_vuln_to_db(scan_id, "Telnet Exposed", "Critical", "Telnet transmits data in plaintext.", "Disable Telnet, use SSH.")
                    elif port in [3306, 5432, 1433]:
                        await add_vuln_to_db(scan_id, f"Database Port {port} Exposed", "Critical", f"Database port {port} is publicly accessible.", "Restrict to internal network.")
                    elif port == 445:
                        await add_vuln_to_db(scan_id, "SMB Port Exposed", "Critical", "SMB port 445 is exposed, highly vulnerable to exploits.", "Block port 445 externally.")
                    elif port == 9200:
                        await add_vuln_to_db(scan_id, "Elasticsearch Exposed", "Critical", "Elasticsearch is running publicly.", "Restrict Elasticsearch access.")
                    elif port == 2375:
                        await add_vuln_to_db(scan_id, "Docker API Exposed", "Critical", "Unauthenticated Docker API port is exposed.", "Secure Docker daemon with TLS.")
                    elif port == 80:
                        await add_vuln_to_db(scan_id, "Unencrypted HTTP Server", "Medium", "Port 80 is open.", "Redirect all traffic to HTTPS.")
                    
                    await check_cves_for_service(scan_id, service, version)


    await log_to_db(scan_id, "Checking web protocols...", progress=50)

    if platform == 'web' or (80 in open_ports or 443 in open_ports):
        scheme = "https" if 443 in open_ports or target.startswith('https') else "http"
        base_url = f"{scheme}://{clean_target}"
        
        if scheme == "https":
            await log_to_db(scan_id, "Starting SSLScan...", progress=55)
            await run_sslscan(scan_id, clean_target)
            
            await log_to_db(scan_id, "Verifying SSL/TLS configuration...")
            try:
                context = ssl.create_default_context()
                with socket.create_connection((clean_target, 443), timeout=3.0) as sock:
                    with context.wrap_socket(sock, server_hostname=clean_target) as ssock:
                        version_tls = ssock.version()
                        if version_tls in ['TLSv1', 'TLSv1.1']:
                            await log_to_db(scan_id, f"Weak TLS Version Detected: {version_tls} [VULNERABLE]")
                            await add_vuln_to_db(scan_id, "Weak SSL/TLS Version", "High", f"The server negotiated {version_tls}, which is obsolete.", "Enforce TLS 1.2+.")
                        else:
                            await log_to_db(scan_id, f"TLS Configuration checks out ({version_tls}) [SAFE]")
            except Exception:
                pass
        
        await log_to_db(scan_id, "Launching API Discovery...", progress=60)
        await do_api_discovery(scan_id, base_url)
        
        await log_to_db(scan_id, "Launching Tech Fingerprint...", progress=65)
        await do_tech_fingerprint(scan_id, base_url)
        
        await log_to_db(scan_id, "Launching DNS/OSINT checks...", progress=70)
        await do_dns_osint_check(scan_id, clean_target)
        
        await log_to_db(scan_id, "Launching Data probes...", progress=75)
        await do_user_info_probe(scan_id, base_url)
        
        await log_to_db(scan_id, "Launching Crawler and Fuzzer...", progress=80)
        await do_crawler_fuzzer(scan_id, base_url)
        
        await log_to_db(scan_id, "Launching Nikto Web Scanner...", progress=82)
        await run_nikto_scan(scan_id, clean_target)
        
        await log_to_db(scan_id, "Launching Fuzzing operations...", progress=85)
        await do_injection_probe(scan_id, base_url)
        
        await log_to_db(scan_id, "Launching Authentication checks...", progress=95)
        await do_auth_cors_check(scan_id, base_url)

    elif platform in ['android', 'ios']:
        await log_to_db(scan_id, f"Performing mobile target verification...")
        await asyncio.sleep(1)
        for port in open_ports:
            if port in [8080, 8443, 8888, 3000, 4000]:
                await add_vuln_to_db(scan_id, f"Dev/Debug Port Exposed ({port})", "Medium", f"Port {port} is typically used for development/debugging.", "Close development ports in production.")

    end_time = time.time()
    duration = round(end_time - start_time, 2)
    
    await asyncio.sleep(1)
    await log_to_db(scan_id, f"Scan operation completed in {duration} seconds.")
    await log_to_db(scan_id, f"Found {len(open_ports)} open port(s).")
    await log_to_db(scan_id, "Engine shutting down gracefully.")
    await finish_scan(scan_id, "completed")

async def run_source_scan(scan_id: str, repo_url: str):
    await log_to_db(scan_id, f"Initializing SOURCE CODE scan engine...", progress=5)
    await log_to_db(scan_id, f"Target repository: {repo_url}")
    
    tmp_dir = f"/tmp/scans/{scan_id}"
    os.makedirs(tmp_dir, exist_ok=True)
    
    try:
        await log_to_db(scan_id, "Cloning repository...", progress=15)
        def _clone():
            return subprocess.run(["git", "clone", "--depth", "1", repo_url, tmp_dir], capture_output=True, text=True)
        
        loop = asyncio.get_event_loop()
        clone_res = await loop.run_in_executor(None, _clone)
        
        if clone_res.returncode != 0:
            await log_to_db(scan_id, f"Failed to clone repository: {clone_res.stderr}")
            await finish_scan(scan_id, "failed")
            return
            
        await log_to_db(scan_id, "Repository cloned successfully. Starting Semgrep analysis...", progress=30)
        
        def _run_semgrep():
            cmd = ["semgrep", "scan", "--config", "auto", "--json", tmp_dir]
            return subprocess.run(cmd, capture_output=True, text=True)
            
        semgrep_res = await loop.run_in_executor(None, _run_semgrep)
        await log_to_db(scan_id, "Semgrep analysis completed. Parsing results...", progress=80)
        
        try:
            data = json.loads(semgrep_res.stdout)
            results = data.get("results", [])
            
            await log_to_db(scan_id, f"Found {len(results)} potential issue(s).", progress=90)
            
            for index, res in enumerate(results):
                # Throttle DB writes if too many results
                if index > 0 and index % 20 == 0:
                    await asyncio.sleep(0.5)

                path = res.get("path", "").replace(tmp_dir + "/", "")
                line = res.get("start", {}).get("line", "Unknown")
                extra = res.get("extra", {})
                msg = extra.get("message", "No message provided.")
                sev_raw = extra.get("severity", "WARNING").upper()
                
                severity = "Critical" if sev_raw == "ERROR" else "High" if sev_raw == "WARNING" else "Medium"
                
                title_parts = res.get("check_id", "Semgrep Finding").split(".")
                title = title_parts[-1] if title_parts else "Semgrep Finding"
                snippet = extra.get("lines", "").strip()
                
                description = f"**File:** {path}\n**Line:** {line}\n\n{msg}"
                if snippet:
                    description += f"\n\n**Code Snippet:**\n```\n{snippet}\n```"
                
                await add_vuln_to_db(
                    scan_id,
                    title=f"Source Code Issue: {title}",
                    severity=severity,
                    description=description,
                    solution="Review the provided code snippet and apply the recommended secure coding practices."
                )
        except json.JSONDecodeError:
             await log_to_db(scan_id, "Failed to parse Semgrep JSON output. Checking plain output...")
             await log_to_db(scan_id, f"Semgrep details: {semgrep_res.stderr[:500]}")
             
    except Exception as e:
        await log_to_db(scan_id, f"Source scan encountered an error: {str(e)}")
    finally:
        await log_to_db(scan_id, "Cleaning up temporary files...", progress=95)
        try:
             shutil.rmtree(tmp_dir, ignore_errors=True)
        except:
             pass
        
        await log_to_db(scan_id, "Engine shutting down gracefully.")
        await finish_scan(scan_id, "completed")


# ─────────────────────────────────────────────
#  APK STATIC ANALYSIS (androguard)
# ─────────────────────────────────────────────

DANGEROUS_PERMISSIONS = {
    "android.permission.READ_CONTACTS":       ("High",     "Access to device contacts may expose PII."),
    "android.permission.READ_CALL_LOG":       ("High",     "Access to call history is highly sensitive."),
    "android.permission.PROCESS_OUTGOING_CALLS": ("High",  "App can intercept outgoing phone calls."),
    "android.permission.SEND_SMS":            ("High",     "App can send SMS messages silently."),
    "android.permission.RECEIVE_SMS":         ("Medium",   "App can read incoming SMS messages."),
    "android.permission.RECORD_AUDIO":        ("Medium",   "App can record audio via the microphone."),
    "android.permission.CAMERA":              ("Medium",   "App has access to device camera."),
    "android.permission.ACCESS_FINE_LOCATION":("Medium",   "App can track precise GPS location."),
    "android.permission.READ_EXTERNAL_STORAGE": ("Low",    "App can read files from external storage."),
    "android.permission.WRITE_EXTERNAL_STORAGE": ("Medium","App can write files to external storage."),
    "android.permission.GET_ACCOUNTS":        ("Medium",   "App can enumerate device accounts (Google, etc.)."),
    "android.permission.READ_PHONE_STATE":    ("Medium",   "App can read device IMEI and phone number."),
    "android.permission.USE_BIOMETRIC":       ("Low",      "App uses biometric authentication APIs."),
    "android.permission.MANAGE_EXTERNAL_STORAGE": ("High", "Broad access to all external storage (Android 11+)."),
    "android.permission.REQUEST_INSTALL_PACKAGES": ("High","App can install other APKs silently."),
    "android.permission.SYSTEM_ALERT_WINDOW": ("High",     "App can draw over other apps (overlay attack risk)."),
    "android.permission.BIND_DEVICE_ADMIN":   ("Critical", "App requests device administrator privileges."),
    "android.permission.CHANGE_NETWORK_STATE":("Low",      "App can toggle network connectivity."),
    "android.permission.BLUETOOTH_ADMIN":     ("Low",      "App can manage Bluetooth devices."),
}

SECRET_PATTERNS = [
    ("API Key / Token", r'(?i)(api[_-]?key|api[_-]?token|auth[_-]?token)\s*[=:]\s*["\']?[\w\-]{16,}'),
    ("AWS Access Key",  r'AKIA[0-9A-Z]{16}'),
    ("Private Key Header", r'-----BEGIN (RSA |EC )?PRIVATE KEY-----'),
    ("Hardcoded Password", r'(?i)(password|passwd|secret)\s*[=:]\s*["\'][\w!@#$%^&*]{6,}["\']'),
    ("Firebase URL",    r'https://[a-z0-9-]+\.firebaseio\.com'),
    ("Google OAuth Key",r'AIza[0-9A-Za-z\-_]{35}'),
    ("JWT Token",       r'eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}'),
    ("Hardcoded IP",    r'(?<!\.)(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)(?!\.)'),
]

async def run_apk_scan(scan_id: str, apk_path: str):
    import re
    await log_to_db(scan_id, "Initializing APK Static Analysis engine...", progress=5)

    try:
        from androguard.misc import AnalyzeAPK
    except ImportError:
        await log_to_db(scan_id, "androguard is not installed. Cannot perform APK analysis.")
        await finish_scan(scan_id, "failed")
        return

    try:
        await log_to_db(scan_id, f"Loading APK file: {os.path.basename(apk_path)}", progress=10)

        def _load_apk():
            return AnalyzeAPK(apk_path)

        loop = asyncio.get_event_loop()
        apk_obj, _, _ = await loop.run_in_executor(None, _load_apk)

        # ── 1. Basic Info ──────────────────────────────────────────────────
        app_name    = apk_obj.get_app_name()
        package     = apk_obj.get_package()
        version     = apk_obj.get_androidversion_name()
        min_sdk     = apk_obj.get_min_sdk_version()
        target_sdk  = apk_obj.get_target_sdk_version()

        await log_to_db(scan_id, f"APK loaded → App: {app_name} | Package: {package} | Version: {version}", progress=20)
        await log_to_db(scan_id, f"SDK → Min: {min_sdk} | Target: {target_sdk}")

        if min_sdk and int(min_sdk) < 21:
            await log_to_db(scan_id, f"Min SDK is {min_sdk} (Android 5.0 or earlier) — very outdated [WARNING]")
            await add_vuln_to_db(
                scan_id,
                title="Very Low Minimum SDK Version",
                severity="Medium",
                description=f"The app targets Android {min_sdk} as minimum, which means it may run on devices with serious known vulnerabilities.",
                solution="Raise minSdkVersion to at least 24 (Android 7.0) to benefit from modern OS security."
            )

        # ── 2. Manifest flags ──────────────────────────────────────────────
        await log_to_db(scan_id, "Checking AndroidManifest.xml flags...", progress=30)

        if apk_obj.get_attribute_value("application", "debuggable") == "true":
            await log_to_db(scan_id, "AndroidManifest: android:debuggable=true [VULNERABLE]")
            await add_vuln_to_db(
                scan_id,
                title="Debuggable Application",
                severity="High",
                description="The app is marked as debuggable in AndroidManifest.xml. Attackers can attach a debugger to the process and extract sensitive data.",
                solution="Set android:debuggable=false in your Manifest (or let the build system manage it via release build type)."
            )
        else:
            await log_to_db(scan_id, "Debuggable flag: false [SAFE]")

        if apk_obj.get_attribute_value("application", "allowBackup") == "true":
            await log_to_db(scan_id, "AndroidManifest: android:allowBackup=true [WARNING]")
            await add_vuln_to_db(
                scan_id,
                title="Backup Allowed (allowBackup=true)",
                severity="Medium",
                description="Any user with ADB access (or a backup app) can extract the app's private data because android:allowBackup is enabled.",
                solution="Set android:allowBackup=false unless user data backup is explicitly required."
            )
        else:
            await log_to_db(scan_id, "AllowBackup flag: false [SAFE]")

        if apk_obj.get_attribute_value("application", "networkSecurityConfig") is None:
            await log_to_db(scan_id, "No Network Security Config defined [WARNING]")
            await add_vuln_to_db(
                scan_id,
                title="Missing Network Security Configuration",
                severity="Medium",
                description="The app does not define a Network Security Config, which means it may trust user-installed CA certificates and be vulnerable to MITM attacks on older Android versions.",
                solution="Add a res/xml/network_security_config.xml and reference it in the Manifest."
            )

        # ── 3. Permissions ────────────────────────────────────────────────
        await log_to_db(scan_id, "Analysing declared permissions...", progress=45)
        declared = apk_obj.get_permissions()
        dangerous_found = []

        for perm in declared:
            if perm in DANGEROUS_PERMISSIONS:
                sev, detail = DANGEROUS_PERMISSIONS[perm]
                perm_short = perm.replace("android.permission.", "")
                dangerous_found.append(perm_short)
                await log_to_db(scan_id, f"Dangerous permission: {perm_short} [{sev.upper()}]")
                await add_vuln_to_db(
                    scan_id,
                    title=f"Dangerous Permission: {perm_short}",
                    severity=sev,
                    description=detail,
                    solution=f"Remove {perm} if not strictly necessary, or document the business justification."
                )

        if dangerous_found:
            await log_to_db(scan_id, f"Total dangerous permissions found: {len(dangerous_found)}")
        else:
            await log_to_db(scan_id, "No dangerous permissions found [SAFE]")

        # ── 4. Exported components ────────────────────────────────────────
        await log_to_db(scan_id, "Scanning exported Activities, Services and Receivers...", progress=60)
        exported_count = 0
        for comp_type in ["activity", "service", "receiver", "provider"]:
            try:
                for comp in apk_obj.get_declared_permissions_with_meta():
                    pass  # just warm up
                items = apk_obj.get_activities() if comp_type == "activity" else \
                        apk_obj.get_services()   if comp_type == "service"   else \
                        apk_obj.get_receivers()  if comp_type == "receiver"  else \
                        apk_obj.get_providers()
                for item in items:
                    await asyncio.sleep(0)  # Yield to prevent blocking
                    exported = apk_obj.get_attribute_value(comp_type, "exported", name=item)
                    if exported == "true":
                        exported_count += 1
                        await log_to_db(scan_id, f"Exported {comp_type}: {item} [WARNING]")
                        await add_vuln_to_db(
                            scan_id,
                            title=f"Exported {comp_type.capitalize()}: {item.split('.')[-1]}",
                            severity="Medium",
                            description=f"The {comp_type} '{item}' is exported and can be invoked by other apps without authentication.",
                            solution=f"Set android:exported=false on '{item}' unless required by design. Add android:permission to protect exported components."
                        )
            except Exception:
                pass

        if exported_count == 0:
            await log_to_db(scan_id, "No unexpectedly exported components found [SAFE]")

        # ── 5. Hardcoded secrets scan (strings in resources) ─────────────
        await log_to_db(scan_id, "Scanning for hardcoded secrets in APK resources...", progress=75)
        secrets_found = 0
        try:
            def _scan_secrets():
                found = []
                try:
                    res_obj = apk_obj.get_android_resources()
                    if not res_obj: return found
                    strings = res_obj.get_resolved_strings()
                    if not strings: return found
                    all_strings = []
                    for pkg_strings in strings.values():
                        for locale_strings in pkg_strings.values():
                            all_strings.extend(locale_strings.values())

                    for label, pattern in SECRET_PATTERNS:
                        for s in all_strings:
                            if isinstance(s, str) and re.search(pattern, s):
                                found.append(label)
                                break
                except Exception:
                    pass
                return found

            found_secrets = await loop.run_in_executor(None, _scan_secrets)
            for label in found_secrets:
                secrets_found += 1
                await log_to_db(scan_id, f"Potential {label} found in resources [VULNERABLE]")
                await add_vuln_to_db(
                    scan_id,
                    title=f"Hardcoded Secret in Resources: {label}",
                    severity="Critical",
                    description=f"A pattern matching a {label} was found embedded in the app's string resources. Hardcoded secrets can be extracted by decompiling the APK.",
                    solution="Remove all secrets from source code/resources. Use secure storage (Keystore, remote secrets management)."
                )
        except Exception as e:
            await log_to_db(scan_id, f"String resource scan skipped: {str(e)}")

        if secrets_found == 0:
            await log_to_db(scan_id, "No hardcoded secrets detected in resources [SAFE]")

        # ── 6. Certificate check ──────────────────────────────────────────
        await log_to_db(scan_id, "Verifying APK signing certificate...", progress=88)
        try:
            certs = apk_obj.get_certificates_der_v2() or apk_obj.get_certificates_der_v3()
            if not certs:
                certs = apk_obj.get_signature_names()
            if certs:
                await log_to_db(scan_id, f"APK is signed ({len(certs)} certificate(s) found) [SAFE]")
            else:
                await log_to_db(scan_id, "APK does not appear to be signed [VULNERABLE]")
                await add_vuln_to_db(
                    scan_id,
                    title="APK Not Properly Signed",
                    severity="High",
                    description="The APK file does not contain a valid signing certificate. Unsigned APKs are not accepted by Play Store and may indicate tampering.",
                    solution="Sign the APK with a valid keystore before distribution."
                )
        except Exception as e:
            await log_to_db(scan_id, f"Certificate check skipped: {str(e)}")

        await log_to_db(scan_id, "APK static analysis complete.", progress=95)

    except Exception as e:
        await log_to_db(scan_id, f"APK analysis failed: {str(e)}")
    finally:
        # Clean up uploaded file
        try:
            if os.path.exists(apk_path):
                os.remove(apk_path)
            parent = os.path.dirname(apk_path)
            if os.path.isdir(parent):
                shutil.rmtree(parent, ignore_errors=True)
        except Exception:
            pass

        await log_to_db(scan_id, "Engine shutting down gracefully.")
        await finish_scan(scan_id, "completed")

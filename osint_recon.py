#!/usr/bin/env python3
"""
OSINT Reconnaissance Tool
Comprehensive domain intelligence gathering tool that extracts:
- WHOIS information
- DNS/NSLookup records
- Subdomains & Emails (theHarvester-style)
- Website metadata
"""

import requests
import subprocess
import re
import os
import socket
from datetime import datetime
from urllib.parse import urlparse

# Optional: BeautifulSoup for web scraping
try:
    from bs4 import BeautifulSoup
    BS4_AVAILABLE = True
except ImportError:
    BS4_AVAILABLE = False

# ANSI Colors
class Colors:
    RED = '\033[1;31m'
    GREEN = '\033[1;32m'
    YELLOW = '\033[1;33m'
    BLUE = '\033[1;34m'
    MAGENTA = '\033[1;35m'
    CYAN = '\033[1;36m'
    WHITE = '\033[1;37m'
    RESET = '\033[0m'

Gr = Colors.GREEN
Re = Colors.RED
Ye = Colors.YELLOW
Cy = Colors.CYAN
Wh = Colors.WHITE
Blu = Colors.BLUE
Mage = Colors.MAGENTA

# Request settings
REQUEST_TIMEOUT = 15


def print_banner():
    """Print tool banner."""
    banner = f"""
{Cy}╔══════════════════════════════════════════════════════════╗
║{Wh}           OSINT RECONNAISSANCE TOOL                      {Cy}║
║{Gr}    Domain Intelligence & Information Gathering           {Cy}║
╚══════════════════════════════════════════════════════════╝{Wh}
    """
    print(banner)


def make_request(url, timeout=REQUEST_TIMEOUT):
    """Make HTTP request with error handling."""
    try:
        response = requests.get(url, timeout=timeout, headers={
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        })
        response.raise_for_status()
        return response
    except Exception as e:
        return None


# ============================================================
# 1. WHOIS LOOKUP
# ============================================================
def whois_lookup(domain):
    """
    Extract WHOIS information:
    - Domain name
    - Registrar
    - Creation & expiry date
    - Name servers
    - Organization details
    """
    print(f"\n{Cy}[1/4] WHOIS Lookup{Wh}")
    print(f"{Cy}{'─' * 50}{Wh}")
    
    result = {
        'domain_name': domain,
        'registrar': 'N/A',
        'creation_date': 'N/A',
        'expiry_date': 'N/A',
        'updated_date': 'N/A',
        'name_servers': [],
        'organization': 'N/A',
        'registrant_country': 'N/A',
        'status': []
    }
    
    # Try RDAP first (modern WHOIS)
    rdap_url = f"https://rdap.verisign.com/com/v1/domain/{domain}"
    response = make_request(rdap_url)
    
    if response:
        try:
            data = response.json()
            
            # Domain name
            result['domain_name'] = data.get('ldhName', domain)
            
            # Status
            result['status'] = data.get('status', [])
            
            # Events (dates)
            for event in data.get('events', []):
                action = event.get('eventAction', '')
                date = event.get('eventDate', '')[:10] if event.get('eventDate') else ''
                
                if 'registration' in action:
                    result['creation_date'] = date
                elif 'expiration' in action:
                    result['expiry_date'] = date
                elif 'last changed' in action or 'last update' in action:
                    result['updated_date'] = date
            
            # Name servers
            for ns in data.get('nameservers', []):
                ns_name = ns.get('ldhName', '') if isinstance(ns, dict) else str(ns)
                if ns_name:
                    result['name_servers'].append(ns_name)
            
            # Entities (registrar, registrant)
            for entity in data.get('entities', []):
                roles = entity.get('roles', [])
                vcard = entity.get('vcardArray', [None, []])
                
                if 'registrar' in roles and vcard and len(vcard) > 1:
                    for item in vcard[1]:
                        if isinstance(item, list) and item[0] == 'fn':
                            result['registrar'] = item[3]
                            break
                
                if 'registrant' in roles and vcard and len(vcard) > 1:
                    for item in vcard[1]:
                        if isinstance(item, list) and item[0] == 'org':
                            result['organization'] = item[3]
                        if isinstance(item, list) and item[0] == 'adr':
                            if isinstance(item[3], list) and len(item[3]) > 5:
                                result['registrant_country'] = item[3][6] if len(item[3]) > 6 else 'N/A'
                                
        except Exception as e:
            print(f"  {Ye}RDAP parsing error, trying fallback...{Wh}")
    
    # Fallback 1: Try traditional whois command for organization/country
    if result['organization'] == 'N/A' or result['registrant_country'] == 'N/A':
        try:
            whois_output = subprocess.run(
                ['whois', domain],
                capture_output=True,
                text=True,
                timeout=15
            )
            whois_text = whois_output.stdout.lower()
            
            # Parse organization from whois output
            org_patterns = [
                r'registrant organization:\s*(.+)',
                r'registrant org:\s*(.+)',
                r'org-name:\s*(.+)',
                r'organization:\s*(.+)',
                r'registrant:\s*(.+)',
                r'owner:\s*(.+)',
                r'admin organization:\s*(.+)',
                r'tech organization:\s*(.+)'
            ]
            
            country_patterns = [
                r'registrant country:\s*(.+)',
                r'registrant country code:\s*(.+)',
                r'country:\s*(.+)',
                r'registrant state/province:\s*(.+)',
                r'admin country:\s*(.+)'
            ]
            
            whois_lines = whois_output.stdout
            
            if result['organization'] == 'N/A':
                for pattern in org_patterns:
                    match = re.search(pattern, whois_lines, re.IGNORECASE)
                    if match:
                        org = match.group(1).strip()
                        if org and org.lower() not in ['n/a', 'redacted', 'redacted for privacy', 'data protected', 'not disclosed', 'private', '']:
                            result['organization'] = org
                            break
            
            if result['registrant_country'] == 'N/A':
                for pattern in country_patterns:
                    match = re.search(pattern, whois_lines, re.IGNORECASE)
                    if match:
                        country = match.group(1).strip()
                        if country and country.lower() not in ['n/a', 'redacted', 'redacted for privacy', 'data protected', 'not disclosed', 'private', '']:
                            result['registrant_country'] = country
                            break
                            
        except Exception as e:
            pass
    
    # Fallback 2: Try ip-api for basic info if still N/A
    if result['organization'] == 'N/A' or result['registrant_country'] == 'N/A':
        try:
            ip = socket.gethostbyname(domain)
            ip_response = make_request(f"http://ip-api.com/json/{ip}")
            if ip_response:
                ip_data = ip_response.json()
                if result['organization'] == 'N/A':
                    result['organization'] = ip_data.get('org', 'N/A')
                if result['registrant_country'] == 'N/A':
                    result['registrant_country'] = ip_data.get('country', 'N/A')
        except:
            pass
    
    # Display results
    print(f"  {Wh}Domain Name    : {Gr}{result['domain_name']}{Wh}")
    print(f"  {Wh}Registrar      : {Gr}{result['registrar']}{Wh}")
    print(f"  {Wh}Creation Date  : {Gr}{result['creation_date']}{Wh}")
    print(f"  {Wh}Expiry Date    : {Gr}{result['expiry_date']}{Wh}")
    print(f"  {Wh}Updated Date   : {Gr}{result['updated_date']}{Wh}")
    print(f"  {Wh}Organization   : {Gr}{result['organization']}{Wh}")
    print(f"  {Wh}Country        : {Gr}{result['registrant_country']}{Wh}")
    
    if result['name_servers']:
        print(f"  {Wh}Name Servers   :{Wh}")
        for ns in result['name_servers'][:5]:
            print(f"    {Gr}• {ns}{Wh}")
    
    if result['status']:
        print(f"  {Wh}Status         : {Gr}{', '.join(result['status'][:3])}{Wh}")
    
    return result


# ============================================================
# 2. NSLOOKUP
# ============================================================
def nslookup(domain):
    """
    Extract DNS information using nslookup:
    - IP address
    - DNS records (A, AAAA, MX, NS, TXT, CNAME, SOA)
    - Hosting information
    """
    print(f"\n{Cy}[2/4] NSLookup / DNS Records{Wh}")
    print(f"{Cy}{'─' * 50}{Wh}")
    
    result = {
        'ip_addresses': [],
        'ipv6_addresses': [],
        'mx_records': [],
        'ns_records': [],
        'txt_records': [],
        'cname_records': [],
        'soa_records': [],
        'hosting_info': {}
    }
    
    record_types = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA']
    
    for record_type in record_types:
        try:
            proc = subprocess.run(
                ['nslookup', f'-type={record_type}', domain],
                capture_output=True,
                text=True,
                timeout=10
            )
            
            output = proc.stdout + proc.stderr
            lines = output.split('\n')
            in_answer = False
            
            for line in lines:
                line = line.strip()
                
                if 'Non-authoritative answer' in line or 'Authoritative answers' in line:
                    in_answer = True
                    continue
                
                if in_answer and line:
                    if record_type == 'A' and 'Address:' in line:
                        addr = line.split('Address:')[-1].strip()
                        if addr and not addr.startswith('#') and ':' not in addr:
                            result['ip_addresses'].append(addr)
                    
                    elif record_type == 'AAAA' and 'Address:' in line:
                        addr = line.split('Address:')[-1].strip()
                        if addr and ':' in addr:
                            result['ipv6_addresses'].append(addr)
                    
                    elif record_type == 'MX' and ('mail exchanger' in line.lower() or 'mx' in line.lower()):
                        result['mx_records'].append(line)
                    
                    elif record_type == 'NS' and ('nameserver' in line.lower() or '=' in line):
                        if '=' in line:
                            ns = line.split('=')[-1].strip()
                            result['ns_records'].append(ns)
                        else:
                            result['ns_records'].append(line)
                    
                    elif record_type == 'TXT' and ('text' in line.lower() or '"' in line):
                        result['txt_records'].append(line)
                    
                    elif record_type == 'CNAME' and ('canonical name' in line.lower() or '=' in line):
                        result['cname_records'].append(line)
                    
                    elif record_type == 'SOA':
                        result['soa_records'].append(line)
                        
        except subprocess.TimeoutExpired:
            print(f"  {Ye}[{record_type}] Query timed out{Wh}")
        except FileNotFoundError:
            print(f"  {Re}nslookup not found. Install dnsutils/bind-utils.{Wh}")
            break
        except Exception:
            pass
    
    # Get hosting info from IP
    if result['ip_addresses']:
        try:
            ip = result['ip_addresses'][0]
            ip_response = make_request(f"http://ip-api.com/json/{ip}")
            if ip_response:
                ip_data = ip_response.json()
                result['hosting_info'] = {
                    'isp': ip_data.get('isp', 'N/A'),
                    'org': ip_data.get('org', 'N/A'),
                    'as': ip_data.get('as', 'N/A'),
                    'country': ip_data.get('country', 'N/A'),
                    'city': ip_data.get('city', 'N/A'),
                }
        except:
            pass
    
    # Display results
    print(f"  {Wh}IPv4 Addresses :{Wh}")
    if result['ip_addresses']:
        for ip in result['ip_addresses']:
            print(f"    {Gr}• {ip}{Wh}")
    else:
        print(f"    {Ye}None found{Wh}")
    
    if result['ipv6_addresses']:
        print(f"  {Wh}IPv6 Addresses :{Wh}")
        for ip in result['ipv6_addresses']:
            print(f"    {Gr}• {ip}{Wh}")
    
    if result['mx_records']:
        print(f"  {Wh}MX Records     :{Wh}")
        for mx in result['mx_records'][:5]:
            print(f"    {Gr}• {mx}{Wh}")
    
    if result['ns_records']:
        print(f"  {Wh}NS Records     :{Wh}")
        for ns in result['ns_records'][:5]:
            print(f"    {Gr}• {ns}{Wh}")
    
    if result['txt_records']:
        print(f"  {Wh}TXT Records    :{Wh}")
        for txt in result['txt_records'][:3]:
            display = txt[:60] + '...' if len(txt) > 60 else txt
            print(f"    {Gr}• {display}{Wh}")
    
    if result['hosting_info']:
        print(f"  {Wh}Hosting Info   :{Wh}")
        print(f"    {Gr}ISP     : {result['hosting_info'].get('isp', 'N/A')}{Wh}")
        print(f"    {Gr}Org     : {result['hosting_info'].get('org', 'N/A')}{Wh}")
        print(f"    {Gr}AS      : {result['hosting_info'].get('as', 'N/A')}{Wh}")
        print(f"    {Gr}Location: {result['hosting_info'].get('city', 'N/A')}, {result['hosting_info'].get('country', 'N/A')}{Wh}")
    
    return result


# ============================================================
# 3. THEHARVESTER-STYLE OSINT
# ============================================================
def harvester_osint(domain):
    """
    theHarvester-style reconnaissance:
    - Email addresses
    - Subdomains
    - Hosts
    """
    print(f"\n{Cy}[3/4] Subdomain, Email & Host Discovery{Wh}")
    print(f"{Cy}{'─' * 50}{Wh}")
    
    result = {
        'emails': set(),
        'subdomains': set(),
        'hosts': {}
    }
    
    # 1. crt.sh - Certificate Transparency
    print(f"  {Wh}Querying crt.sh...{Wh}", end=' ', flush=True)
    try:
        response = make_request(f"https://crt.sh/?q=%.{domain}&output=json", timeout=30)
        if response:
            certs = response.json()
            for cert in certs[:200]:
                name = cert.get('name_value', '')
                for sub in name.split('\n'):
                    sub = sub.strip().lower()
                    if sub and '*' not in sub and sub.endswith(domain):
                        # Check if it looks like an email
                        if '@' in sub:
                            result['emails'].add(sub)
                        else:
                            result['subdomains'].add(sub)
            print(f"{Gr}✓{Wh}")
        else:
            print(f"{Ye}No response{Wh}")
    except Exception as e:
        print(f"{Re}Failed{Wh}")
    
    # 2. HackerTarget - Subdomains with IPs
    print(f"  {Wh}Querying HackerTarget...{Wh}", end=' ', flush=True)
    try:
        response = make_request(f"https://api.hackertarget.com/hostsearch/?q={domain}")
        if response and 'error' not in response.text.lower():
            for line in response.text.strip().split('\n'):
                if ',' in line:
                    subdomain, ip = line.split(',', 1)
                    if subdomain:
                        result['subdomains'].add(subdomain.lower())
                        result['hosts'][subdomain.lower()] = ip.strip()
            print(f"{Gr}✓{Wh}")
        else:
            print(f"{Ye}Limited{Wh}")
    except Exception:
        print(f"{Re}Failed{Wh}")
    
    # 3. ThreatMiner - Subdomains
    print(f"  {Wh}Querying ThreatMiner...{Wh}", end=' ', flush=True)
    try:
        response = make_request(f"https://api.threatminer.org/v2/domain.php?q={domain}&rt=5")
        if response:
            data = response.json()
            if data.get('results'):
                for sub in data['results']:
                    if isinstance(sub, str):
                        result['subdomains'].add(sub.lower())
            print(f"{Gr}✓{Wh}")
        else:
            print(f"{Ye}No data{Wh}")
    except Exception:
        print(f"{Re}Failed{Wh}")
    
    # 4. AlienVault OTX - Passive DNS (subdomains with IPs)
    print(f"  {Wh}Querying AlienVault OTX...{Wh}", end=' ', flush=True)
    try:
        response = make_request(f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns")
        if response:
            data = response.json()
            for record in data.get('passive_dns', []):
                hostname = record.get('hostname', '')
                if hostname:
                    result['subdomains'].add(hostname.lower())
                address = record.get('address', '')
                if address and hostname:
                    result['hosts'][hostname.lower()] = address
            print(f"{Gr}✓{Wh}")
        else:
            print(f"{Ye}No data{Wh}")
    except Exception:
        print(f"{Re}Failed{Wh}")
    
    # 5. RapidDNS - Subdomains
    print(f"  {Wh}Querying RapidDNS...{Wh}", end=' ', flush=True)
    try:
        response = make_request(f"https://rapiddns.io/subdomain/{domain}?full=1")
        if response:
            matches = set(re.findall(rf'[a-zA-Z0-9][-a-zA-Z0-9\.]*\.{re.escape(domain)}', response.text))
            for match in matches:
                result['subdomains'].add(match.lower())
            print(f"{Gr}✓{Wh}")
        else:
            print(f"{Ye}No data{Wh}")
    except Exception:
        print(f"{Re}Failed{Wh}")
    
    # 6. Hunter.io - Email discovery (public search)
    print(f"  {Wh}Querying Hunter.io...{Wh}", end=' ', flush=True)
    try:
        # Try to get emails from Hunter.io public search
        response = make_request(f"https://hunter.io/trial/v2/domain-search?domain={domain}&limit=10")
        if response:
            try:
                data = response.json()
                for email_data in data.get('emails', []):
                    email = email_data.get('value', '')
                    if email:
                        result['emails'].add(email.lower())
            except:
                pass
        print(f"{Gr}✓{Wh}")
    except Exception:
        print(f"{Ye}Limited{Wh}")
    
    # 7. EmailHarvester from website pages
    print(f"  {Wh}Scraping website for emails...{Wh}", end=' ', flush=True)
    try:
        email_regex = r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'
        
        # Scrape main website
        pages_to_check = [
            f"https://{domain}",
            f"https://{domain}/contact",
            f"https://{domain}/about",
            f"https://{domain}/contact-us",
            f"https://{domain}/about-us",
            f"https://www.{domain}",
            f"https://www.{domain}/contact",
        ]
        
        for page_url in pages_to_check:
            try:
                web_response = make_request(page_url, timeout=5)
                if web_response:
                    found_emails = set(re.findall(email_regex, web_response.text))
                    for email in found_emails:
                        email_lower = email.lower()
                        # Filter valid emails related to domain
                        if domain in email_lower or not any(x in email_lower for x in ['example.com', 'sentry.io', 'schema.org', '.png', '.jpg', '.gif', 'webpack']):
                            if '@' in email and '.' in email.split('@')[1]:
                                result['emails'].add(email_lower)
            except:
                continue
        print(f"{Gr}✓{Wh}")
    except Exception:
        print(f"{Re}Failed{Wh}")
    
    # 8. Google Dork style email search via DuckDuckGo
    print(f"  {Wh}Searching public sources for emails...{Wh}", end=' ', flush=True)
    try:
        # Search for emails using web search
        search_url = f"https://html.duckduckgo.com/html/?q=%40{domain}+email"
        headers = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'}
        response = requests.get(search_url, headers=headers, timeout=10)
        if response:
            found_emails = set(re.findall(email_regex, response.text))
            for email in found_emails:
                email_lower = email.lower()
                if domain in email_lower:
                    result['emails'].add(email_lower)
        print(f"{Gr}✓{Wh}")
    except Exception:
        print(f"{Ye}Limited{Wh}")
    
    # 9. SecurityTrails (public) - More subdomains
    print(f"  {Wh}Querying SecurityTrails...{Wh}", end=' ', flush=True)
    try:
        headers = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'}
        response = requests.get(f"https://securitytrails.com/list/apex_domain/{domain}", headers=headers, timeout=10)
        if response:
            # Extract subdomains from page
            subdomain_pattern = rf'([a-zA-Z0-9][-a-zA-Z0-9]*\.)+{re.escape(domain)}'
            matches = re.findall(subdomain_pattern, response.text)
            for match in set(re.findall(rf'[a-zA-Z0-9][-a-zA-Z0-9\.]*\.{re.escape(domain)}', response.text)):
                result['subdomains'].add(match.lower())
        print(f"{Gr}✓{Wh}")
    except Exception:
        print(f"{Ye}Limited{Wh}")
    
    # 10. Resolve IPs for subdomains that don't have hosts yet
    print(f"  {Wh}Resolving host IPs...{Wh}", end=' ', flush=True)
    try:
        import socket
        resolved_count = 0
        for subdomain in list(result['subdomains'])[:50]:  # Limit to 50 to avoid slowdown
            if subdomain not in result['hosts']:
                try:
                    ip = socket.gethostbyname(subdomain)
                    result['hosts'][subdomain] = ip
                    resolved_count += 1
                except:
                    pass
        print(f"{Gr}✓ ({resolved_count} resolved){Wh}")
    except Exception:
        print(f"{Ye}Partial{Wh}")
    
    # Clean up emails - remove false positives
    clean_emails = set()
    invalid_patterns = ['example.com', 'test.com', 'domain.com', 'email.com', 'sentry', 
                        '.png', '.jpg', '.gif', '.svg', 'webpack', 'schema.org', 'w3.org',
                        'wixpress', 'cloudflare']
    for email in result['emails']:
        if not any(pattern in email.lower() for pattern in invalid_patterns):
            if len(email) < 100 and '@' in email:  # Basic sanity check
                clean_emails.add(email)
    result['emails'] = clean_emails
    
    # Display results
    print(f"\n  {Cy}━━━ RESULTS ━━━{Wh}")
    
    print(f"\n  {Wh}📧 Emails Found: {Gr}{len(result['emails'])}{Wh}")
    if result['emails']:
        for email in sorted(result['emails'])[:15]:
            print(f"    {Gr}• {email}{Wh}")
        if len(result['emails']) > 15:
            print(f"    {Ye}... and {len(result['emails']) - 15} more{Wh}")
    else:
        print(f"    {Ye}No emails discovered from public sources{Wh}")
    
    print(f"\n  {Wh}🌍 Subdomains Found: {Gr}{len(result['subdomains'])}{Wh}")
    if result['subdomains']:
        for sub in sorted(result['subdomains'])[:20]:
            print(f"    {Gr}• {sub}{Wh}")
        if len(result['subdomains']) > 20:
            print(f"    {Ye}... and {len(result['subdomains']) - 20} more{Wh}")
    
    print(f"\n  {Wh}🖥️ Hosts (Subdomain → IP): {Gr}{len(result['hosts'])}{Wh}")
    if result['hosts']:
        for host, ip in sorted(result['hosts'].items())[:20]:
            print(f"    {Gr}• {host} → {ip}{Wh}")
        if len(result['hosts']) > 20:
            print(f"    {Ye}... and {len(result['hosts']) - 20} more{Wh}")
    else:
        print(f"    {Ye}No host-to-IP mappings found{Wh}")
    
    return {
        'emails': list(result['emails']),
        'subdomains': list(result['subdomains']),
        'hosts': result['hosts']
    }


# ============================================================
# 4. WEBSITE METADATA EXTRACTION
# ============================================================
def extract_metadata(domain):
    """
    Extract website metadata:
    - Website title
    - Meta tags
    - Internal and external links
    """
    print(f"\n{Cy}[4/4] Website Metadata Extraction{Wh}")
    print(f"{Cy}{'─' * 50}{Wh}")
    
    result = {
        'title': 'N/A',
        'meta_tags': {},
        'internal_links': [],
        'external_links': [],
        'social_links': [],
        'emails_found': [],
        'phones_found': [],
        'technologies': [],
        'resources': {
            'images': 0,
            'scripts': 0,
            'stylesheets': 0,
            'forms': 0
        }
    }
    
    if not BS4_AVAILABLE:
        print(f"  {Re}BeautifulSoup not installed!{Wh}")
        print(f"  {Ye}Install: pip install beautifulsoup4{Wh}")
        return result
    
    url = f"https://{domain}"
    
    try:
        print(f"  {Wh}Fetching {url}...{Wh}", end=' ', flush=True)
        headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        }
        response = requests.get(url, timeout=REQUEST_TIMEOUT, headers=headers, allow_redirects=True)
        response.raise_for_status()
        print(f"{Gr}✓{Wh}")
        
        soup = BeautifulSoup(response.text, 'html.parser')
        parsed_url = urlparse(url)
        base_domain = parsed_url.netloc
        
        # Title
        result['title'] = soup.title.text.strip() if soup.title else 'No title'
        
        # Meta tags
        for meta in soup.find_all('meta'):
            name = meta.get('name', meta.get('property', ''))
            content = meta.get('content', '')
            charset = meta.get('charset', '')
            
            if charset:
                result['meta_tags']['charset'] = charset
            elif name and content:
                result['meta_tags'][name.lower()] = content
        
        # Links
        social_domains = ['facebook.com', 'twitter.com', 'x.com', 'linkedin.com',
                         'instagram.com', 'youtube.com', 'github.com', 'tiktok.com']
        
        for link in soup.find_all('a', href=True):
            href = link.get('href', '').strip()
            
            if not href or href == '#' or href.startswith('javascript:'):
                continue
            
            # Email
            if href.startswith('mailto:'):
                email = href.replace('mailto:', '').split('?')[0]
                result['emails_found'].append(email)
                continue
            
            # Phone
            if href.startswith('tel:'):
                phone = href.replace('tel:', '')
                result['phones_found'].append(phone)
                continue
            
            # Make absolute
            if href.startswith('/'):
                href = f"https://{base_domain}{href}"
            elif not href.startswith(('http://', 'https://')):
                href = f"https://{base_domain}/{href}"
            
            try:
                link_parsed = urlparse(href)
                link_domain = link_parsed.netloc.lower()
                
                is_social = any(s in link_domain for s in social_domains)
                
                if is_social:
                    result['social_links'].append(href)
                elif link_domain == base_domain or link_domain.endswith('.' + base_domain):
                    result['internal_links'].append(href)
                elif link_domain:
                    result['external_links'].append(href)
            except:
                pass
        
        # Resources
        result['resources']['images'] = len(soup.find_all('img'))
        result['resources']['scripts'] = len(soup.find_all('script'))
        result['resources']['stylesheets'] = len(soup.find_all('link', rel='stylesheet'))
        result['resources']['forms'] = len(soup.find_all('form'))
        
        # Technology detection
        page_text = response.text.lower()
        tech_checks = {
            'jQuery': 'jquery',
            'Bootstrap': 'bootstrap',
            'React': 'react',
            'Vue.js': 'vue',
            'Angular': 'angular',
            'WordPress': 'wordpress',
            'Google Analytics': 'google-analytics',
            'Cloudflare': 'cloudflare'
        }
        
        for tech, keyword in tech_checks.items():
            if keyword in page_text:
                result['technologies'].append(tech)
        
        # Remove duplicates
        result['internal_links'] = list(set(result['internal_links']))
        result['external_links'] = list(set(result['external_links']))
        result['social_links'] = list(set(result['social_links']))
        result['emails_found'] = list(set(result['emails_found']))
        result['phones_found'] = list(set(result['phones_found']))
        
    except requests.exceptions.SSLError:
        print(f"{Re}SSL Error{Wh}")
    except requests.exceptions.ConnectionError:
        print(f"{Re}Connection Error{Wh}")
    except Exception as e:
        print(f"{Re}Error: {e}{Wh}")
    
    # Display results
    print(f"\n  {Wh}Title: {Gr}{result['title']}{Wh}")
    
    print(f"\n  {Wh}Meta Tags:{Wh}")
    important_tags = ['description', 'keywords', 'author', 'og:title', 'og:description']
    for tag in important_tags:
        if tag in result['meta_tags']:
            value = result['meta_tags'][tag]
            display = value[:50] + '...' if len(value) > 50 else value
            print(f"    {Gr}• {tag}: {display}{Wh}")
    
    print(f"\n  {Wh}Links Summary:{Wh}")
    print(f"    {Gr}Internal: {len(result['internal_links'])}{Wh}")
    print(f"    {Gr}External: {len(result['external_links'])}{Wh}")
    print(f"    {Gr}Social  : {len(result['social_links'])}{Wh}")
    
    if result['social_links']:
        print(f"\n  {Wh}Social Links:{Wh}")
        for link in result['social_links'][:5]:
            print(f"    {Mage}• {link}{Wh}")
    
    if result['emails_found']:
        print(f"\n  {Wh}Emails on Page:{Wh}")
        for email in result['emails_found']:
            print(f"    {Gr}• {email}{Wh}")
    
    if result['technologies']:
        print(f"\n  {Wh}Technologies: {Gr}{', '.join(result['technologies'])}{Wh}")
    
    return result


# ============================================================
# SAVE RESULTS TO FILE
# ============================================================
def save_results(domain, whois_data, dns_data, harvester_data, metadata):
    """Save all collected OSINT data to a beautifully formatted text file."""
    
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    filename = f"osint_report_{domain.replace('.', '_')}_{timestamp}.txt"
    
    separator = "=" * 70
    sub_separator = "-" * 70
    
    content = f"""
{separator}
                    OSINT RECONNAISSANCE REPORT
{separator}

Target Domain  : {domain}
Report Generated: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
Tool           : OSINT Reconnaissance Tool v1.0

{separator}
                    COLLECTED OSINT SUMMARY
{separator}

This report contains comprehensive intelligence gathered from multiple
public sources including WHOIS databases, DNS records, certificate
transparency logs, and website analysis.

{separator}
1. DOMAIN OWNERSHIP DETAILS (WHOIS)
{separator}

Domain Name    : {whois_data.get('domain_name', 'N/A')}
Registrar      : {whois_data.get('registrar', 'N/A')}
Organization   : {whois_data.get('organization', 'N/A')}
Country        : {whois_data.get('registrant_country', 'N/A')}

Creation Date  : {whois_data.get('creation_date', 'N/A')}
Expiry Date    : {whois_data.get('expiry_date', 'N/A')}
Updated Date   : {whois_data.get('updated_date', 'N/A')}

Name Servers:
"""
    
    for ns in whois_data.get('name_servers', []):
        content += f"  • {ns}\n"
    
    if whois_data.get('status'):
        content += f"\nStatus: {', '.join(whois_data.get('status', [])[:3])}\n"
    
    content += f"""
{separator}
2. IP ADDRESS & DNS RECORDS
{separator}

IPv4 Addresses:
"""
    
    for ip in dns_data.get('ip_addresses', []):
        content += f"  • {ip}\n"
    
    if dns_data.get('ipv6_addresses'):
        content += "\nIPv6 Addresses:\n"
        for ip in dns_data.get('ipv6_addresses', []):
            content += f"  • {ip}\n"
    
    if dns_data.get('mx_records'):
        content += "\nMX Records (Mail Servers):\n"
        for mx in dns_data.get('mx_records', []):
            content += f"  • {mx}\n"
    
    if dns_data.get('ns_records'):
        content += "\nNS Records (Name Servers):\n"
        for ns in dns_data.get('ns_records', []):
            content += f"  • {ns}\n"
    
    if dns_data.get('txt_records'):
        content += "\nTXT Records:\n"
        for txt in dns_data.get('txt_records', []):
            content += f"  • {txt}\n"
    
    hosting = dns_data.get('hosting_info', {})
    if hosting:
        content += f"""
Hosting Information:
  ISP          : {hosting.get('isp', 'N/A')}
  Organization : {hosting.get('org', 'N/A')}
  AS Number    : {hosting.get('as', 'N/A')}
  Location     : {hosting.get('city', 'N/A')}, {hosting.get('country', 'N/A')}
"""
    
    content += f"""
{separator}
3. EMAILS & SUBDOMAINS (theHarvester-style)
{separator}

Emails Discovered ({len(harvester_data.get('emails', []))}):
"""
    
    if harvester_data.get('emails'):
        for email in sorted(harvester_data.get('emails', [])):
            content += f"  • {email}\n"
    else:
        content += "  No emails discovered from public sources.\n"
    
    content += f"""
Subdomains Discovered ({len(harvester_data.get('subdomains', []))}):
"""
    
    if harvester_data.get('subdomains'):
        hosts = harvester_data.get('hosts', {})
        for sub in sorted(harvester_data.get('subdomains', [])):
            ip = hosts.get(sub, '')
            if ip:
                content += f"  • {sub} ({ip})\n"
            else:
                content += f"  • {sub}\n"
    else:
        content += "  No subdomains discovered.\n"
    
    content += f"""
{separator}
4. WEBSITE METADATA
{separator}

Page Title: {metadata.get('title', 'N/A')}

Meta Tags:
"""
    
    for tag, value in metadata.get('meta_tags', {}).items():
        display = value[:70] + '...' if len(value) > 70 else value
        content += f"  {tag}: {display}\n"
    
    content += f"""
Links Analysis:
  Internal Links : {len(metadata.get('internal_links', []))}
  External Links : {len(metadata.get('external_links', []))}
  Social Links   : {len(metadata.get('social_links', []))}

"""
    
    if metadata.get('social_links'):
        content += "Social Media Links:\n"
        for link in metadata.get('social_links', []):
            content += f"  • {link}\n"
    
    if metadata.get('emails_found'):
        content += "\nEmails Found on Website:\n"
        for email in metadata.get('emails_found', []):
            content += f"  • {email}\n"
    
    if metadata.get('phones_found'):
        content += "\nPhone Numbers Found:\n"
        for phone in metadata.get('phones_found', []):
            content += f"  • {phone}\n"
    
    if metadata.get('technologies'):
        content += f"\nDetected Technologies: {', '.join(metadata.get('technologies', []))}\n"
    
    content += f"""
{separator}
5. PUBLICLY ACCESSIBLE RESOURCES
{separator}

Website Resources:
  Images      : {metadata.get('resources', {}).get('images', 0)}
  Scripts     : {metadata.get('resources', {}).get('scripts', 0)}
  Stylesheets : {metadata.get('resources', {}).get('stylesheets', 0)}
  Forms       : {metadata.get('resources', {}).get('forms', 0)}

Sample Internal Links (first 20):
"""
    
    for link in metadata.get('internal_links', [])[:20]:
        content += f"  • {link}\n"
    
    content += "\nSample External Links (first 15):\n"
    for link in metadata.get('external_links', [])[:15]:
        content += f"  • {link}\n"
    
    content += f"""
{separator}
                    END OF REPORT
{separator}

Report saved: {filename}
Generated by: OSINT Reconnaissance Tool
Disclaimer: This information was gathered from publicly available sources.
            Use responsibly and ethically.
"""
    
    # Save to file
    with open(filename, 'w', encoding='utf-8') as f:
        f.write(content)
    
    return filename


# ============================================================
# SAVE RESULTS TO HTML FILE
# ============================================================
def save_html_report(domain, whois_data, dns_data, harvester_data, metadata):
    """Save all collected OSINT data to a beautifully formatted HTML file."""
    
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    filename = f"osint_report_{domain.replace('.', '_')}_{timestamp}.html"
    
    # Generate HTML content
    html_content = f'''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>OSINT Report - {domain}</title>
    <style>
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}
        
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: #0a0a0a;
            min-height: 100vh;
            color: #ffffff;
            line-height: 1.6;
            padding: 20px;
        }}
        
        .container {{
            max-width: 1200px;
            margin: 0 auto;
        }}
        
        .header {{
            text-align: center;
            padding: 40px 20px;
            background: linear-gradient(135deg, #1a1a1a 0%, #0d0d0d 100%);
            border-radius: 15px;
            margin-bottom: 30px;
            border: 2px solid #f59e0b;
            box-shadow: 0 0 30px rgba(245, 158, 11, 0.2);
        }}
        
        .header h1 {{
            font-size: 2.5em;
            color: #f59e0b;
            text-shadow: 0 0 20px rgba(245, 158, 11, 0.5);
            margin-bottom: 10px;
        }}
        
        .header .subtitle {{
            color: #a855f7;
            font-size: 1.2em;
        }}
        
        .header .domain {{
            font-size: 1.8em;
            color: #22c55e;
            margin-top: 15px;
            padding: 10px 30px;
            background: rgba(34, 197, 94, 0.1);
            border: 1px solid #22c55e;
            border-radius: 25px;
            display: inline-block;
        }}
        
        .meta-info {{
            display: flex;
            justify-content: center;
            gap: 30px;
            margin-top: 20px;
            flex-wrap: wrap;
        }}
        
        .meta-info span {{
            color: #a1a1aa;
            font-size: 0.9em;
        }}
        
        .section {{
            background: linear-gradient(135deg, #141414 0%, #0d0d0d 100%);
            border-radius: 15px;
            margin-bottom: 25px;
            overflow: hidden;
            border: 1px solid #27272a;
        }}
        
        .section-header {{
            padding: 20px 25px;
            display: flex;
            align-items: center;
            gap: 15px;
            cursor: pointer;
            border-bottom: 1px solid #27272a;
        }}
        
        .section-header.whois {{ 
            background: linear-gradient(90deg, rgba(168, 85, 247, 0.2), transparent); 
            border-left: 4px solid #a855f7;
        }}
        .section-header.dns {{ 
            background: linear-gradient(90deg, rgba(34, 197, 94, 0.2), transparent); 
            border-left: 4px solid #22c55e;
        }}
        .section-header.harvester {{ 
            background: linear-gradient(90deg, rgba(245, 158, 11, 0.2), transparent); 
            border-left: 4px solid #f59e0b;
        }}
        .section-header.metadata {{ 
            background: linear-gradient(90deg, rgba(168, 85, 247, 0.2), transparent); 
            border-left: 4px solid #a855f7;
        }}
        .section-header.resources {{ 
            background: linear-gradient(90deg, rgba(34, 197, 94, 0.2), transparent); 
            border-left: 4px solid #22c55e;
        }}
        
        .section-icon {{
            font-size: 1.8em;
        }}
        
        .section-title {{
            font-size: 1.3em;
            font-weight: 600;
            color: #ffffff;
        }}
        
        .section-content {{
            padding: 25px;
            background: #0a0a0a;
        }}
        
        .data-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
            gap: 15px;
        }}
        
        .data-item {{
            background: #1a1a1a;
            padding: 15px 20px;
            border-radius: 10px;
            border-left: 3px solid #f59e0b;
        }}
        
        .data-item.highlight {{
            border-left-color: #22c55e;
        }}
        
        .data-label {{
            color: #a1a1aa;
            font-size: 0.85em;
            text-transform: uppercase;
            letter-spacing: 0.5px;
            margin-bottom: 5px;
        }}
        
        .data-value {{
            color: #ffffff;
            font-size: 1em;
            word-break: break-word;
        }}
        
        .list-section {{
            margin-top: 20px;
        }}
        
        .list-title {{
            color: #f59e0b;
            font-size: 1em;
            margin-bottom: 10px;
            padding-bottom: 5px;
            border-bottom: 1px solid rgba(245, 158, 11, 0.3);
        }}
        
        .item-list {{
            list-style: none;
        }}
        
        .item-list li {{
            padding: 8px 15px;
            margin: 5px 0;
            background: #1a1a1a;
            border-radius: 5px;
            font-family: 'Consolas', monospace;
            font-size: 0.9em;
            transition: background 0.2s;
            color: #e4e4e7;
        }}
        
        .item-list li:hover {{
            background: #262626;
        }}
        
        .item-list li::before {{
            content: "›";
            color: #22c55e;
            margin-right: 10px;
        }}
        
        .tag {{
            display: inline-block;
            padding: 4px 12px;
            margin: 3px;
            background: rgba(168, 85, 247, 0.2);
            border: 1px solid #a855f7;
            border-radius: 15px;
            font-size: 0.85em;
            color: #a855f7;
        }}
        
        .stats-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
            gap: 15px;
            margin-top: 15px;
        }}
        
        .stat-box {{
            text-align: center;
            padding: 20px;
            background: #1a1a1a;
            border-radius: 10px;
            border: 1px solid #27272a;
        }}
        
        .stat-number {{
            font-size: 2em;
            font-weight: bold;
            color: #22c55e;
        }}
        
        .stat-label {{
            color: #a1a1aa;
            font-size: 0.85em;
            margin-top: 5px;
        }}
        
        .link-item {{
            display: block;
            padding: 8px 15px;
            margin: 5px 0;
            background: #1a1a1a;
            border-radius: 5px;
            color: #f59e0b;
            text-decoration: none;
            font-size: 0.85em;
            word-break: break-all;
            transition: background 0.2s;
        }}
        
        .link-item:hover {{
            background: #262626;
        }}
        
        .link-item.external {{
            color: #a855f7;
        }}
        
        .link-item.social {{
            color: #a855f7;
        }}
        
        .email-item {{
            color: #22c55e;
        }}
        
        .footer {{
            text-align: center;
            padding: 30px;
            color: #71717a;
            font-size: 0.9em;
            margin-top: 20px;
            border-top: 1px solid #27272a;
        }}
        
        .badge {{
            display: inline-block;
            padding: 3px 10px;
            border-radius: 10px;
            font-size: 0.75em;
            margin-left: 10px;
        }}
        
        .badge-count {{
            background: rgba(34, 197, 94, 0.2);
            color: #22c55e;
            border: 1px solid #22c55e;
        }}
        
        @media (max-width: 768px) {{
            .header h1 {{
                font-size: 1.8em;
            }}
            
            .data-grid {{
                grid-template-columns: 1fr;
            }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <!-- Header -->
        <div class="header">
            <h1>🔍 OSINT Reconnaissance Report</h1>
            <p class="subtitle">Comprehensive Domain Intelligence</p>
            <div class="domain">{domain}</div>
            <div class="meta-info">
                <span>📅 Generated: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</span>
                <span>🛠️ OSINT Recon Tool v1.0</span>
            </div>
        </div>
        
        <!-- 1. WHOIS Section -->
        <div class="section">
            <div class="section-header whois">
                <span class="section-icon">📋</span>
                <span class="section-title">WHOIS {domain}</span>
            </div>
            <div class="section-content">
                <div class="data-grid">
                    <div class="data-item">
                        <div class="data-label">Domain Name</div>
                        <div class="data-value">{whois_data.get('domain_name', 'N/A')}</div>
                    </div>
                    <div class="data-item">
                        <div class="data-label">Registrar</div>
                        <div class="data-value">{whois_data.get('registrar', 'N/A')}</div>
                    </div>
                    <div class="data-item highlight">
                        <div class="data-label">Creation Date</div>
                        <div class="data-value">{whois_data.get('creation_date', 'N/A')}</div>
                    </div>
                    <div class="data-item highlight">
                        <div class="data-label">Expiry Date</div>
                        <div class="data-value">{whois_data.get('expiry_date', 'N/A')}</div>
                    </div>
                    <div class="data-item">
                        <div class="data-label">Organization</div>
                        <div class="data-value">{whois_data.get('organization', 'N/A')}</div>
                    </div>
                    <div class="data-item">
                        <div class="data-label">Country</div>
                        <div class="data-value">{whois_data.get('registrant_country', 'N/A')}</div>
                    </div>
                </div>
                '''
    
    # Name servers
    if whois_data.get('name_servers'):
        html_content += '''
                <div class="list-section">
                    <div class="list-title">Name Servers</div>
                    <ul class="item-list">
        '''
        for ns in whois_data.get('name_servers', []):
            html_content += f'                        <li>{ns}</li>\n'
        html_content += '''                    </ul>
                </div>
        '''
    
    html_content += f'''
            </div>
        </div>
        
        <!-- 2. DNS Section -->
        <div class="section">
            <div class="section-header dns">
                <span class="section-icon">🌐</span>
                <span class="section-title">NSLookup {domain}</span>
            </div>
            <div class="section-content">
    '''
    
    # IP Addresses
    html_content += '''
                <div class="list-section">
                    <div class="list-title">IPv4 Addresses</div>
                    <ul class="item-list">
    '''
    for ip in dns_data.get('ip_addresses', ['N/A']):
        html_content += f'                        <li>{ip}</li>\n'
    html_content += '''                    </ul>
                </div>
    '''
    
    # MX Records
    if dns_data.get('mx_records'):
        html_content += '''
                <div class="list-section">
                    <div class="list-title">MX Records (Mail Servers)</div>
                    <ul class="item-list">
        '''
        for mx in dns_data.get('mx_records', []):
            html_content += f'                        <li>{mx}</li>\n'
        html_content += '''                    </ul>
                </div>
        '''
    
    # NS Records
    if dns_data.get('ns_records'):
        html_content += '''
                <div class="list-section">
                    <div class="list-title">NS Records</div>
                    <ul class="item-list">
        '''
        for ns in dns_data.get('ns_records', []):
            html_content += f'                        <li>{ns}</li>\n'
        html_content += '''                    </ul>
                </div>
        '''
    
    # Hosting Info
    hosting = dns_data.get('hosting_info', {})
    if hosting:
        html_content += f'''
                <div class="list-section">
                    <div class="list-title">Hosting Information</div>
                    <div class="data-grid">
                        <div class="data-item">
                            <div class="data-label">ISP</div>
                            <div class="data-value">{hosting.get('isp', 'N/A')}</div>
                        </div>
                        <div class="data-item">
                            <div class="data-label">Organization</div>
                            <div class="data-value">{hosting.get('org', 'N/A')}</div>
                        </div>
                        <div class="data-item">
                            <div class="data-label">AS Number</div>
                            <div class="data-value">{hosting.get('as', 'N/A')}</div>
                        </div>
                        <div class="data-item">
                            <div class="data-label">Location</div>
                            <div class="data-value">{hosting.get('city', 'N/A')}, {hosting.get('country', 'N/A')}</div>
                        </div>
                    </div>
                </div>
        '''
    
    html_content += f'''
            </div>
        </div>
        
        <!-- 3. Harvester Section -->
        <div class="section">
            <div class="section-header harvester">
                <span class="section-icon">🔎</span>
                <span class="section-title">theHarvester {domain}</span>
    '''
    
    html_content += f'''
                <span class="badge badge-count">{len(harvester_data.get('subdomains', []))} subdomains</span>
                <span class="badge badge-count">{len(harvester_data.get('emails', []))} emails</span>
                <span class="badge badge-count">{len(harvester_data.get('hosts', {}))} hosts</span>
            </div>
            <div class="section-content">
    '''
    
    # Emails
    html_content += '''
                <div class="list-section">
                    <div class="list-title">📧 Email Addresses</div>
    '''
    if harvester_data.get('emails'):
        html_content += '<ul class="item-list">\n'
        for email in sorted(harvester_data.get('emails', [])):
            html_content += f'                        <li class="email-item">{email}</li>\n'
        html_content += '                    </ul>\n'
    else:
        html_content += '<p style="color: #9ca3af; padding: 10px;">No emails discovered from public sources.</p>\n'
    
    # Subdomains
    html_content += '''
                </div>
                <div class="list-section">
                    <div class="list-title">🌍 Subdomains</div>
                    <ul class="item-list">
    '''
    hosts = harvester_data.get('hosts', {})
    for sub in sorted(harvester_data.get('subdomains', []))[:50]:
        ip = hosts.get(sub, '')
        if ip:
            html_content += f'                        <li>{sub} <span style="color: #6b7280;">({ip})</span></li>\n'
        else:
            html_content += f'                        <li>{sub}</li>\n'
    
    if len(harvester_data.get('subdomains', [])) > 50:
        html_content += f'                        <li style="color: #fbbf24;">... and {len(harvester_data.get("subdomains", [])) - 50} more</li>\n'
    
    html_content += '''                    </ul>
                </div>
    '''
    
    # Hosts (Subdomain → IP mappings)
    hosts = harvester_data.get('hosts', {})
    if hosts:
        html_content += f'''
                <div class="list-section">
                    <div class="list-title">🖥️ Hosts (Subdomain → IP Mappings) <span class="badge badge-count">{len(hosts)} resolved</span></div>
                    <ul class="item-list">
        '''
        for subdomain, ip in sorted(hosts.items())[:100]:
            html_content += f'                        <li><span style="color: #f59e0b;">{subdomain}</span> → <span style="color: #22c55e;">{ip}</span></li>\n'
        
        if len(hosts) > 100:
            html_content += f'                        <li style="color: #fbbf24;">... and {len(hosts) - 100} more hosts</li>\n'
        
        html_content += '''                    </ul>
                </div>
        '''
    
    html_content += '''
            </div>
        </div>
        
        <!-- 4. Metadata Section -->
        <div class="section">
            <div class="section-header metadata">
                <span class="section-icon">📄</span>
                <span class="section-title">Website Metadata</span>
            </div>
            <div class="section-content">
    '''
    
    html_content += f'''
                <div class="data-item" style="margin-bottom: 20px;">
                    <div class="data-label">Page Title</div>
                    <div class="data-value" style="font-size: 1.2em;">{metadata.get('title', 'N/A')}</div>
                </div>
    '''
    
    # Meta tags
    if metadata.get('meta_tags'):
        html_content += '''
                <div class="list-section">
                    <div class="list-title">Meta Tags</div>
                    <div class="data-grid">
        '''
        for tag, value in list(metadata.get('meta_tags', {}).items())[:10]:
            display_value = value[:100] + '...' if len(str(value)) > 100 else value
            html_content += f'''
                        <div class="data-item">
                            <div class="data-label">{tag}</div>
                            <div class="data-value">{display_value}</div>
                        </div>
            '''
        html_content += '''
                    </div>
                </div>
        '''
    
    # Technologies
    if metadata.get('technologies'):
        html_content += '''
                <div class="list-section">
                    <div class="list-title">🔧 Detected Technologies</div>
                    <div>
        '''
        for tech in metadata.get('technologies', []):
            html_content += f'                        <span class="tag">{tech}</span>\n'
        html_content += '''
                    </div>
                </div>
        '''
    
    # Stats
    html_content += f'''
                <div class="stats-grid">
                    <div class="stat-box">
                        <div class="stat-number">{len(metadata.get('internal_links', []))}</div>
                        <div class="stat-label">Internal Links</div>
                    </div>
                    <div class="stat-box">
                        <div class="stat-number">{len(metadata.get('external_links', []))}</div>
                        <div class="stat-label">External Links</div>
                    </div>
                    <div class="stat-box">
                        <div class="stat-number">{len(metadata.get('social_links', []))}</div>
                        <div class="stat-label">Social Links</div>
                    </div>
                    <div class="stat-box">
                        <div class="stat-number">{metadata.get('resources', {}).get('images', 0)}</div>
                        <div class="stat-label">Images</div>
                    </div>
                </div>
            </div>
        </div>
        
        <!-- 5. Resources Section -->
        <div class="section">
            <div class="section-header resources">
                <span class="section-icon">🔗</span>
                <span class="section-title">Publicly Accessible Resources</span>
            </div>
            <div class="section-content">
    '''
    
    # Social links
    if metadata.get('social_links'):
        html_content += '''
                <div class="list-section">
                    <div class="list-title">Social Media Links</div>
        '''
        for link in metadata.get('social_links', []):
            html_content += f'                    <a href="{link}" target="_blank" class="link-item social">{link}</a>\n'
        html_content += '                </div>\n'
    
    # Internal links
    if metadata.get('internal_links'):
        html_content += '''
                <div class="list-section">
                    <div class="list-title">Internal Links (Sample)</div>
        '''
        for link in metadata.get('internal_links', [])[:15]:
            html_content += f'                    <a href="{link}" target="_blank" class="link-item">{link}</a>\n'
        if len(metadata.get('internal_links', [])) > 15:
            html_content += f'                    <p style="color: #9ca3af; padding: 10px;">... and {len(metadata.get("internal_links", [])) - 15} more</p>\n'
        html_content += '                </div>\n'
    
    # External links
    if metadata.get('external_links'):
        html_content += '''
                <div class="list-section">
                    <div class="list-title">External Links (Sample)</div>
        '''
        for link in metadata.get('external_links', [])[:10]:
            html_content += f'                    <a href="{link}" target="_blank" class="link-item external">{link}</a>\n'
        if len(metadata.get('external_links', [])) > 10:
            html_content += f'                    <p style="color: #9ca3af; padding: 10px;">... and {len(metadata.get("external_links", [])) - 10} more</p>\n'
        html_content += '                </div>\n'
    
    html_content += f'''
            </div>
        </div>
        
        <!-- Footer -->
        <div class="footer">
            <p>Generated by OSINT Reconnaissance Tool</p>
            <p style="margin-top: 10px;">⚠️ This information was gathered from publicly available sources. Use responsibly and ethically.</p>
        </div>
    </div>
</body>
</html>
'''
    
    # Save HTML file
    with open(filename, 'w', encoding='utf-8') as f:
        f.write(html_content)
    
    return filename


# ============================================================
# MAIN FUNCTION
# ============================================================
def main():
    """Main entry point."""
    print_banner()
    
    domain = input(f"\n{Wh}Enter target domain {Gr}(e.g., example.com){Wh}: {Gr}").strip()
    
    if not domain:
        print(f"{Re}Error: Please enter a domain name.{Wh}")
        return
    
    # Clean domain
    domain = domain.replace('http://', '').replace('https://', '').split('/')[0]
    
    print(f"\n{Cy}Starting OSINT reconnaissance for: {Gr}{domain}{Wh}")
    print(f"{Cy}{'═' * 50}{Wh}")
    
    # Run all modules
    whois_data = whois_lookup(domain)
    dns_data = nslookup(domain)
    harvester_data = harvester_osint(domain)
    metadata = extract_metadata(domain)
    
    # Save results
    print(f"\n{Cy}{'═' * 50}{Wh}")
    print(f"{Cy}Saving results...{Wh}")
    
    txt_filename = save_results(domain, whois_data, dns_data, harvester_data, metadata)
    html_filename = save_html_report(domain, whois_data, dns_data, harvester_data, metadata)
    
    print(f"\n{Gr}✓ Text report saved to: {Wh}{txt_filename}")
    print(f"{Gr}✓ HTML report saved to: {Wh}{html_filename}")
    print(f"\n{Cy}OSINT reconnaissance complete!{Wh}\n")


if __name__ == "__main__":
    main()

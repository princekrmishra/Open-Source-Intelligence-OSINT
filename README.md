# OSINT Reconnaissance Tool

A standalone Python tool for comprehensive domain intelligence gathering.

## Features

### 1. WHOIS Lookup
- Domain name
- Registrar information
- Creation & expiry dates
- Name servers
- Organization details

### 2. NSLookup / DNS Records
- IPv4 & IPv6 addresses
- MX records (mail servers)
- NS records (name servers)
- TXT records
- CNAME records
- Hosting provider information

### 3. Subdomain & Email Discovery (theHarvester-style)
- Email addresses associated with domain
- Subdomains from multiple sources:
  - crt.sh (Certificate Transparency)
  - HackerTarget
  - ThreatMiner
  - AlienVault OTX
  - RapidDNS
- Host-to-IP mappings

### 4. Website Metadata Extraction
- Page title
- Meta tags (description, keywords, Open Graph, etc.)
- Internal links
- External links
- Social media links
- Detected technologies
- Resource counts (images, scripts, forms)

## Installation

```bash
# Navigate to the tool directory
cd osint_recon

# Install required dependencies
pip install requests beautifulsoup4

# Make executable (Linux/Mac)
chmod +x osint_recon.py
```

## Requirements

- Python 3.6+
- `requests` library
- `beautifulsoup4` library (for metadata extraction)
- `nslookup` command (usually pre-installed on Linux/Mac)

## Usage

```bash
# Run the tool
python osint_recon.py

# Or make it executable and run directly
./osint_recon.py
```

### Example

```
Enter target domain (e.g., example.com): google.com

[1/4] WHOIS Lookup
──────────────────────────────────────────────────
  Domain Name    : google.com
  Registrar      : MarkMonitor Inc.
  Creation Date  : 1997-09-15
  ...

[2/4] NSLookup / DNS Records
──────────────────────────────────────────────────
  IPv4 Addresses :
    • 142.250.190.78
  ...

[3/4] Subdomain & Email Discovery
──────────────────────────────────────────────────
  Querying crt.sh... ✓
  Querying HackerTarget... ✓
  ...

[4/4] Website Metadata Extraction
──────────────────────────────────────────────────
  Title: Google
  ...

✓ Report saved to: osint_report_google_com_2026-01-07_12-30-45.txt
```

## Output

The tool generates a detailed text report containing:

1. **Collected OSINT Summary** - Overview of findings
2. **Domain Ownership Details** - WHOIS information
3. **IP Address & DNS Records** - Complete DNS picture
4. **Emails & Subdomains** - Discovered assets
5. **Website Metadata** - Page analysis
6. **Publicly Accessible Resources** - Links and resources

## Data Sources

- **RDAP/WHOIS**: Verisign RDAP API
- **DNS**: Local nslookup command
- **Subdomains**: 
  - crt.sh (Certificate Transparency)
  - HackerTarget API
  - ThreatMiner API
  - AlienVault OTX
  - RapidDNS
- **Hosting Info**: ip-api.com
- **Metadata**: Direct website scraping

## Legal Disclaimer

This tool is designed for legitimate security research and reconnaissance purposes only. The information gathered is from publicly available sources. Always ensure you have proper authorization before scanning any domain or system.

## License

MIT License - Use responsibly and ethically.

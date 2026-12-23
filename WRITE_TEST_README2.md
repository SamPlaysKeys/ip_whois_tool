# IP WHOIS Lookup Tool

A Python command-line tool for looking up WHOIS information for IP addresses using multiple sources and methods. This tool helps network administrators, security professionals, and researchers gather information about IP addresses quickly and efficiently. Output is generated in multiple methods to meet different use cases.

## Quick Start

```bash
# Install dependencies
pip install -r requirements.txt

# Look up a single IP
python ip_lookup.py -i 8.8.8.8

# Look up multiple IPs from a file
python ip_lookup.py -f example_ips.txt -o results.csv
```

## Features

- **Multiple Resolvers**: Choose between IPWhois (RDAP), Python-WHOIS, or system whois command
- **Automatic Fallback**: Tries multiple resolution methods automatically
- **Caching**: Built-in caching to avoid repeated queries
- **Flexible Output**: Export results in CSV, JSON, or human-readable text format
- **Rich Console Output**: Beautiful formatted tables with progress indicators
- **Bulk Processing**: Process multiple IP addresses from command line or file
- **Rate Limiting**: Respect WHOIS server limitations with configurable rate limiting

## Installation

### Prerequisites

- Python 3.9 or higher

  > **Note on Python 3.8:** Support for 3.8 has been dropped (and it is no longer tested in CI). It can still work if you pin `python-whois==0.9.5`, the last release that supports Python 3.8; newer `python-whois` releases use syntax that fails on 3.8.
- System whois command (optional, for system resolver)

### Installation Steps

```bash
# Clone the repository
git clone https://github.com/SamPlaysKeys/ip_whois_tool.git
cd ip_whois_tool
```

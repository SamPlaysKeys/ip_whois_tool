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

# Create a virtual environment (optional but recommended)
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

### Install as a Package

```bash
pip install -e .
```

This installs the following command-line tools:
- `ip-whois` - Main WHOIS lookup tool
- `ip-lookup` - Alias for ip-whois
- `ip-whois-tool` - Package name alias (for `uvx`/`uv tool run`)

## Usage

### Command Line Interface

```bash
# Look up a single IP with text output
python ip_lookup.py -i 8.8.8.8 --format text

# Look up multiple IPs
python ip_lookup.py -i 8.8.8.8 -i 1.1.1.1 -o results.csv

# Look up IPs from a file with JSON output
python ip_lookup.py -f example_ips.txt --format json -o results.json

# Use a specific resolver
python ip_lookup.py -i 8.8.8.8 --lookup-method ipwhois

# Force system whois command
python ip_lookup.py -i 8.8.8.8 --force-system-whois

# Disable caching and parallel processing
python ip_lookup.py -f example_ips.txt --no-cache --no-parallel

# Verbose output with debug logging
python ip_lookup.py -i 8.8.8.8 -v
```

### Command Line Options

```
usage: ip_lookup.py [-h] [-i IP] [-f FILE] [-o OUTPUT] [--format {csv,json,text}]
                    [-v] [--lookup-method {auto,ipwhois,pythonwhois,system}]
                    [--force-system-whois] [--no-cache] [--timeout TIMEOUT]
                    [--rate-limit RATE_LIMIT] [--no-parallel] [--clear-cache]
                    [--cache-info] [--version]
```

| Option | Description |
|--------|-------------|
| `-i, --ip IP` | IP address to look up (can be used multiple times) |
| `-f, --file FILE` | File containing IP addresses (one per line) |
| `-o, --output OUTPUT` | Output file path |
| `--format {csv,json,text}` | Output format (default: csv) |
| `-v, --verbose` | Enable verbose output |
| `--lookup-method` | WHOIS lookup method: auto, ipwhois, pythonwhois, or system |
| `--force-system-whois` | Force use of system whois command |
| `--no-cache` | Disable caching |
| `--timeout TIMEOUT` | WHOIS lookup timeout in seconds (default: 30) |
| `--rate-limit RATE_LIMIT` | Minimum time between lookups in seconds (default: 1.0) |
| `--no-parallel` | Disable parallel processing |
| `--clear-cache` | Clear the cache before running |
| `--cache-info` | Show cache statistics and exit |
| `--version` | Show version information |

### Python API

```python
from whois_tool import WhoisEngine

# Create engine
engine = WhoisEngine()

# Look up a single IP
result = engine.lookup("8.8.8.8")
print(result)

# Look up multiple IPs
results = engine.lookup_many(["8.8.8.8", "1.1.1.1"])

# Use specific resolver
result = engine.lookup("8.8.8.8", method="ipwhois")
```

### Advanced Usage

```python
from whois_tool import WhoisEngine
from whois_tool.cache import CacheManager

# Custom cache configuration
cache = CacheManager(cache_dir="./my_cache", ttl=7200)
engine = WhoisEngine(cache=cache)

# Bulk lookup with custom settings
results = engine.lookup_many(
    ips=["8.8.8.8", "1.1.1.1"],
    method="auto",
    parallel=True,
    max_workers=5
)
```

## Output Formats

### CSV Format

CSV output includes the following columns:
- IP Address
- ASN
- ASN Country
- ASN Description
- Network CIDR
- Organization
- Country
- Registry
- Last Updated

### JSON Format

JSON output provides structured data with all available WHOIS fields:

```json
[
  {
    "ip": "8.8.8.8",
    "asn": "AS15169",
    "asn_country_code": "US",
    "asn_description": "GOOGLE - Google LLC, US",
    "network": {
      "cidr": "8.8.8.0/24",
      "name": "GOOGLE"
    },
    "organization": "Google LLC",
    "country": "US"
  }
]
```

### Text Format

Human-readable text output with formatted sections and colored console display.

## Configuration

### Environment Variables

- `WHOIS_CACHE_DIR`: Override default cache directory
- `WHOIS_TIMEOUT`: Default timeout for WHOIS lookups
- `WHOIS_RATE_LIMIT`: Default rate limit between requests

### Cache Management

```bash
# Show cache statistics
python ip_lookup.py --cache-info

# Clear cache
python ip_lookup.py --clear-cache
```

## Resolvers

### IPWhois Resolver
- Uses RDAP protocol (modern replacement for WHOIS)
- Fast and reliable for IP address information
- Primary resolver for most lookups

### Python-WHOIS Resolver
- Traditional WHOIS protocol implementation
- Useful for domain-based lookups
- Fallback for IP lookups

### System WHOIS Resolver
- Uses system `whois` command
- Requires whois utility to be installed
- Last resort fallback

## Performance Tips

1. **Use parallel processing** for bulk lookups (enabled by default)
2. **Enable caching** to avoid repeated queries (enabled by default)
3. **Adjust rate limiting** based on your WHOIS server requirements
4. **Use IPWhois resolver** for fastest IP lookups

## Troubleshooting

### Common Issues

1. **"whois command not found"**
   - Install whois utility or use IPWhois resolver
   - On Ubuntu/Debian: `sudo apt-get install whois`
   - On macOS: `brew install whois`

2. **Timeout errors**
   - Increase timeout with `--timeout` option
   - Check network connectivity
   - Some WHOIS servers may be slow or unavailable

3. **Rate limit errors**
   - Increase rate limit with `--rate-limit` option
   - Reduce parallel workers

4. **Permission errors**
   - Check write permissions for cache directory
   - Use custom cache directory via environment variable

## Development

### Running Tests

```bash
pytest tests/
```

### Code Style

The project uses black, isort, and ruff for code formatting and linting:

```bash
black .
isort .
ruff check .
```

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Examples

### Example: Bulk IP Analysis

```bash
# Create a file with IP addresses
cat > ips.txt << EOF
8.8.8.8
1.1.1.1
208.67.222.222
EOF

# Run bulk lookup with JSON output
python ip_lookup.py -f ips.txt --format json -o analysis.json

# View results
cat analysis.json
```

### Example: Quick Single Lookup

```bash
# Get Google DNS information
python ip_lookup.py -i 8.8.8.8 --format text -v
```

An example file (`example_ips.txt`) is included with well-known IP addresses that you can use to test the tool:

```bash
# Try the example file
./ip_lookup.py -f example_ips.txt

# Save results from example file
./ip_lookup.py -f example_ips.txt -o results.csv
```

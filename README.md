# url-repo-enrichment-toolkit

A toolkit for analysing URLs that enables you to quickly enhance numerous links using GitHub, SSL and network analysis, in order to identify any red flags and assess their reliability.

> **Note:** For simplicity, the first version is a single-file implementation (`main.py`). 
> In the future, it may be possible to switch to a modular architecture to facilitate the integration of new parsers (e.g. WHOIS, DNS).

## Overview

`url-repo-enrichment-toolkit` is a Python-based tool designed to analyze and enrich URLs with multiple layers of intelligence:

- Network response analysis  
- SSL certificate inspection  
- GitHub repository metadata  

The aim is to identify and prioritise suspicious URLs.

## Features

- HTTP status code validation  
- SSL certificate extraction (issuer, fingerprint, age)  
- GitHub repository analysis:
  - Stars & forks  
  - Repository age  
  - Issues & wiki availability  
  - Description presence  
- Red flag detection system  
- CSV generation  

## Installation

```bash
git clone https://github.com/your-username/url-repo-enrichment-toolkit.git
cd url-repo-enrichment-toolkit
pip install -r requirements.txt
````

## Environment Variables

Optional but recommended for GitHub API:

```bash
export GITHUB_TOKEN=your_token_here
```

## Usage

1. Create a file with URLs (e.g. `url_list.txt`):

```
https://github.com/user/repo
example.com
https://suspicious-site.xyz
```

2. Run the script:

```bash
python main.py
```

3. Output will be saved as:

```
url_enriched.csv
```

## Output

The generated CSV includes:

* URL
* HTTP status
* SSL certificate details
* GitHub metadata (if applicable)
* Red flags
* Total number of detected issues

## Red Flags examples

* Low GitHub stars/forks
* Very recent repository
* Missing description
* Disabled issues/wiki
* Non-200 HTTP responses
* Recently issued SSL certificates
* SSL hostname mismatch

## Use Cases

* Prioritisation of a large list of unclassified URLs.
* Module to be integrated into a detection pipeline - ex. SOAR platform
* Data enrichment

## Notes

* GitHub API rate limits may apply without a token.
* This tool is meant for **analysis**, not definitive security judgments.

## Future Improvements

* Domain reputation integration
* WHOIS data enrichment
* HTML/DOM analysis
* Risk scoring system
* CLI arguments support

## License

MIT License




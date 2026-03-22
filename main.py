import os
import csv
import logging
from dataclasses import dataclass, field, asdict
from typing import List, Optional
from datetime import datetime, timezone
from urllib.parse import urlparse
import requests

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID
import ssl
import socket

# ******* CONFIG ***********
GITHUB_TOKEN = os.getenv("GITHUB_TOKEN")
TIMEOUT = 10
MIN_REPO_AGE_DAYS = 30
MIN_STARS = 5
MIN_FORKS = 3
MIN_SSL_AGE_DAYS = 15

logging.basicConfig(level=logging.INFO)

# ******* DATA MODEL ***********
@dataclass
class AnalysisResult:
    url: str
    status_code: Optional[int] = None
    ssl_issuer: Optional[str] = None
    ssl_fingerprint: Optional[str] = None
    ssl_valid_from: Optional[str] = None
    age_certificate: Optional[int] = None

    github_stars: Optional[int] = None
    github_forks: Optional[int] = None
    github_age_days: Optional[int] = None
    github_has_issues: Optional[bool] = None
    github_has_wiki: Optional[bool] = None
    github_description: Optional[str] = None

    red_flags: List[str] = field(default_factory=list)
    error: Optional[str] = None

    def add_flag(self, msg: str):
        self.red_flags.append(msg)

    @property
    def red_flags_count(self) -> int:
        return len(self.red_flags)

# ******* HTTP CLIENT ***********
class HttpClient:
    def __init__(self):
        self.session = requests.Session()
        self.headers = {
            "User-Agent": "Mozilla/5.0"
        }

    def get(self, url):
        return self.session.get(url, headers=self.headers, timeout=TIMEOUT, verify=False)

# ******* GITHUB ANALYZER ***********
class GithubAnalyzer:
    def analyze(self, url: str, result: AnalysisResult):
        parsed = urlparse(url)
        if "github.com" not in parsed.netloc:
            return

        parts = parsed.path.strip("/").split("/")
        if len(parts) < 2:
            return

        owner, repo = parts[:2]
        api_url = f"https://api.github.com/repos/{owner}/{repo}"

        try:
            headers = {
                "Authorization": f"Bearer {GITHUB_TOKEN}" if GITHUB_TOKEN else ""
            }
            r = requests.get(api_url, headers=headers, timeout=TIMEOUT)

            if r.status_code != 200:
                result.add_flag("[GITHUB] The repository is not accessible")
                return

            data = r.json()
            result.github_stars = data.get("stargazers_count", 0)
            result.github_forks = data.get("forks_count", 0)
            result.github_has_issues = data.get('has_issues', False)
            result.github_has_wiki = data.get('has_wiki', False)
            result.github_description = data.get('description') or ""

            created_at = datetime.strptime(
                data["created_at"], "%Y-%m-%dT%H:%M:%SZ"
            ).replace(tzinfo=timezone.utc)

            age_days = (datetime.now(timezone.utc) - created_at).days
            result.github_age_days = age_days

            if age_days < MIN_REPO_AGE_DAYS:
                result.add_flag(f"[GITHUB] Repository is too recent ({age_days} days)")

            if result.github_stars < MIN_STARS:
                result.add_flag(f"[GITHUB] Low community trust: only {result.github_stars} stars")

            if result.github_forks < MIN_FORKS:
                result.add_flag(f"[GITHUB] Low engagement: only {result.github_forks} forks")
                    
            if not result.github_has_issues:
                result.add_flag("[GITHUB] Issues are disabled: this might be used to hide negative feedback")

            if not result.github_has_wiki:
                result.add_flag("[GITHUB] No wiki provided for this project")

            if not result.github_description:
                result.add_flag("[GITHUB] No project description provided")

        except requests.RequestException:
            result.error = "GitHub API Error"

# ******* NETWORK ANALYZER ***********
class NetworkAnalyzer:
    def __init__(self, client: HttpClient):
        self.client = client

    def analyze(self, url: str, result: AnalysisResult):
        try:
            r = self.client.get(url)
            result.status_code = r.status_code

            if r.status_code != 200:
                result.add_flag(f"[NETWORK] Status {r.status_code}")

        except requests.RequestException as e:
            logging.error(f"SSL error {url}: {e}")
            result.error = f"SSL error: {str(e)}"


# ******* SSL ANALYZER ***********
class SSLAnalyzer:
    def analyze(self, url: str, result: AnalysisResult):
        try:
            hostname = urlparse(url).hostname
            if not hostname:
                result.error = "Missing or invalid hostname"
                return

            context = ssl.create_default_context()
            
            try:
                with socket.create_connection((hostname, 443), timeout=TIMEOUT) as sock:
                    with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                        cert_der = ssock.getpeercert(binary_form=True)
            
            except ssl.SSLCertVerificationError as ssl_err:
                if "hostname mismatch" in str(ssl_err).lower() or "not valid for" in str(ssl_err).lower():
                    result.add_flag(f"[SSL] Hostname mismatch: certificate is not valid for {hostname}")
                    return
                else:
                    raise ssl_err
               
            cert = x509.load_der_x509_certificate(cert_der)


            issuers = cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
            if issuers:
                result.ssl_issuer = issuers[0].value
            else:
                orgs = cert.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
                result.ssl_issuer = orgs[0].value if orgs else "Unknown Issuer"

            valid_from = cert.not_valid_before_utc
            now = datetime.now(timezone.utc)
            
            age_days = (now - valid_from).days
            
            result.ssl_fingerprint = cert.fingerprint(hashes.SHA256()).hex()
            result.ssl_valid_from = valid_from.isoformat()
            result.age_certificate = age_days

            if age_days < MIN_SSL_AGE_DAYS:
                result.add_flag(f"[SSL] Very recent certificate ({age_days} days)")

        except Exception as e:
            logging.error(f"SSL error {url}: {e}")
            result.error = f"SSL error: {str(e)}"

# ******* ANALYZER ***********
class LinkAnalyzer:
    def __init__(self):
        self.client = HttpClient()
        self.github = GithubAnalyzer()
        self.network = NetworkAnalyzer(self.client)
        self.ssl = SSLAnalyzer()

    def analyze(self, url: str) -> AnalysisResult:
        result = AnalysisResult(url=url)

        self.network.analyze(url, result)
        self.ssl.analyze(url, result)
        self.github.analyze(url, result)

        return result

# ******* PROCESSOR ***********
def load_urls(file_path: str) -> List[str]:
    with open(file_path, encoding="utf-8") as f:
        return [line.strip() for line in f if line.strip()]


def save_results(results: List[AnalysisResult], output: str):
    if not results:
        return

    fieldnames = list(asdict(results[0]).keys())
    
    if "red_flags_count" not in fieldnames:
        fieldnames.append("red_flags_count")

    with open(output, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()

        for r in results:
            row = asdict(r)
            row["red_flags_count"] = r.red_flags_count
            writer.writerow(row)



def process(file_path: str, output: str):
    urls = load_urls(file_path)
    analyzer = LinkAnalyzer()

    results = []

    for url in urls:
        if not url.startswith("http"):
            url = "https://" + url

        logging.info(f"Analysing {url}")
        res = analyzer.analyze(url)
        results.append(res)

    save_results(results, output)


# ******* MAIN **********
if __name__ == "__main__":
    process("url_list.txt", "url_enriched.csv")

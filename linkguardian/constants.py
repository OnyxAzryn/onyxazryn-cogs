import re
from typing import Any, Dict

JSONDict = Dict[str, Any]

RATE_LIMIT = 4  # VirusTotal Free Tier: 4 requests per minute
TIME_WINDOW = 60  # Time window in seconds (1 minute)
URL_REGEX = r'https?://(?:[a-z0-9\-]+\.)+[a-z]{2,}(?:[/?#][^\s]*)?'
IPV4_REGEX = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
IPV6_REGEX = r'\b(?:[A-F0-9]{1,4}:){7}[A-F0-9]{1,4}\b'

# Pre-compiled patterns used for every message scan.
UNIFIED_REGEX = re.compile(f"(?i)({URL_REGEX}|{IPV4_REGEX}|{IPV6_REGEX})")
IP_REGEX = re.compile(f"({IPV4_REGEX}|{IPV6_REGEX})")
# Exclude Quttera engine due to false positives, and calculate totals
# Exclude CRDF, who returns 0.0.0.0 as Malicious
EXCLUDED_ANALYZERS = ["Quttera", "CRDF"]
REDIRECT_STATUSES = {301, 302, 303, 307, 308}
MAX_EXPANSION_HOPS = 5
EXPANSION_TIMEOUT = 5  # Seconds per redirect hop.
EXPANSION_TTL = 3600  # Seconds an expansion result is cached.
BROWSER_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0 Safari/537.36"
)
VIRUS_TOTAL_API = "https://www.virustotal.com/api/v3"
# A 404 on a URL/IP lookup – or a 200 whose engines have not run yet – means
# no verdict exists.  The report is never re-fetched blindly: for URLs a
# fresh scan is submitted (POST /urls) and the report is first re-checked
# after VT_SCAN_SUBMIT_WAIT seconds; further checks spaced
# VT_SCAN_RETRY_DELAY apart, up to VT_SCAN_MAX_ATTEMPTS in total, only happen
# while that submitted scan is still in flight.  The API has no submission
# endpoint for IPs, so a 404 on an IP fails immediately instead of retrying.
VT_SCAN_MAX_ATTEMPTS = 3  # Maximum report checks per lookup (first GET included).
VT_SCAN_RETRY_DELAY = 5  # Seconds between checks of a still-pending submitted scan.
VT_SCAN_SUBMIT_WAIT = 10  # Seconds between submitting a scan and fetching its report.
# Seconds a VirusTotal verdict stays cached, keyed per URL.  Keying per host
# would let one clean scan vouch for every other path on the same host
# (shared hosting, user-content domains), so a TTL-bounded per-URL cache is
# the poisonability tradeoff: re-verified once the verdict goes stale.
VERDICT_TTL = 900
# Upper bound on cached verdicts.  Expired entries are pruned first, then the
# entry expiring soonest, so a unique-URL flood cannot grow the cache without
# bound.
VERDICT_CACHE_MAX = 4096
IDENTIFIER = 923480957876572539
TLS_CHECK_TIMEOUT = 5  # Seconds allowed for a TLS handshake during certificate validation.
# OpenSSL X509 verification error codes (X509_STORE_CTX_get_error), surfaced through
# ssl.SSLCertVerificationError.verify_code.  Used to classify certificate failures.
X509_V_ERR_CERT_NOT_YET_VALID = 9
X509_V_ERR_CERT_HAS_EXPIRED = 10
X509_V_ERR_HOSTNAME_MISMATCH = 62
# Maximum number of distinct hosts tracked per guild for the ``top`` command.
# When exceeded, the least-hit entries are dropped.
MAX_TRACKED_LINKS = 500
# Seconds between background flushes of the in-memory link-hit counters to the
# ``link_hits`` custom group.  One storage write per active guild per interval
# instead of one per scanned message.
LINK_HITS_FLUSH_INTERVAL = 60

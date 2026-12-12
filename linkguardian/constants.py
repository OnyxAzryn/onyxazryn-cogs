RATE_LIMIT = 4  # VirusTotal Free Tier: 4 requests per minute
TIME_WINDOW = 60  # Time window in seconds (1 minute)
URL_REGEX = r'https?://(?:[a-z0-9\-]+\.)+[a-z]{2,}(?:[/?#][^\s]*)?'
IPV4_REGEX = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
IPV6_REGEX = r'\b(?:[A-F0-9]{1,4}:){7}[A-F0-9]{1,4}\b'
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
# A 404 on a URL/IP lookup means the scan has not finished yet, so the
# lookup is retried up to VT_SCAN_MAX_ATTEMPTS times, spaced apart.
VT_SCAN_MAX_ATTEMPTS = 3
VT_SCAN_RETRY_DELAY = 5  # Seconds to wait between retries.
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

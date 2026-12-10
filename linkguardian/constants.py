RATE_LIMIT = 4  # VirusTotal Free Tier: 4 requests per minute
TIME_WINDOW = 60  # Time window in seconds (1 minute)
URL_REGEX = r'https?://(?:[a-z0-9\-]+\.)+[a-z]{2,}(?:[/?#][^\s]*)?'
IPV4_REGEX = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
IPV6_REGEX = r'\b(?:[A-F0-9]{1,4}:){7}[A-F0-9]{1,4}\b'
# Exclude Quttera engine due to false positives, and calculate totals
# Exclude CRDF, who returns 0.0.0.0 as Malicious
EXCLUDED_ANALYZERS = ["Quttera", "CRDF"]
SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "cutt.ly",
    "rb.gy",
    "rebrand.ly",
    "tiny.cc",
    "shorturl.at",
    "adf.ly",
    "trib.al",
    "lnk.to",
    "dlvr.it",
    "ift.tt",
}
REDIRECT_STATUSES = {301, 302, 303, 307, 308}
MAX_EXPANSION_HOPS = 5
EXPANSION_TIMEOUT = 5  # Seconds per redirect hop.
EXPANSION_TTL = 3600  # Seconds an expansion result is cached.
BROWSER_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0 Safari/537.36"
)
VIRUS_TOTAL_API = "https://www.virustotal.com/api/v3"
IDENTIFIER = 923480957876572539

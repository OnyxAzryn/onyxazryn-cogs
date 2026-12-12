from typing import List, Tuple

from .constants import IP_REGEX


def read_hosts_file_domains(f) -> List[str]:
    """
    Read a hosts file and return a list of all domain/host names it contains.

    Parameters
    ----------
    f
        A hosts file

    Returns
    -------
    List[str]
        All host names found, preserving order of appearance.
    """
    domains: List[str] = []

    # Read the file line‑by‑line
    for raw_line in f.readlines():
        line = raw_line.strip()
        # ------------------------------------------------------------------
        # Skip blank lines and remove full‑line comments (lines that start with "#")
        # ------------------------------------------------------------------
        if not line or line.startswith("#"):
            continue

        # ------------------------------------------------------------------
        # Strip inline comments – everything after the first "#"
        # ------------------------------------------------------------------
        if "#" in line:
            line = line.split("#", 1)[0].strip()

        # ------------------------------------------------------------------
        # Split the remaining tokens:  IP  HOST1  HOST2 …
        # ------------------------------------------------------------------
        parts = line.split()
        if len(parts) < 2:
            # No host names on this line – ignore it
            continue

        # The first token is the IP address, the rest are host names
        host_names = parts[1:]

        # Append them to the result list
        domains.extend(host_names)

    return domains


def read_ip_file_ips(f) -> Tuple[List[str], int]:
    """
    Read a plain list containing one bare IP literal per line.

    Unlike a hosts file there is no leading address; the first token of each
    non-comment line is the entry itself.  Blank lines and comments are
    skipped, inline comments are stripped.

    Parameters
    ----------
    f
        An open text file of bare IP literals

    Returns
    -------
    Tuple[List[str], int]
        The valid IP literals (in order) and the number of lines whose first
        token was not a valid IP, so callers can sanity-check the result.
    """
    ips: List[str] = []
    invalid = 0

    for raw_line in f.readlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue

        token = line.split()[0]
        if IP_REGEX.fullmatch(token):
            ips.append(token)
        else:
            invalid += 1

    return ips, invalid
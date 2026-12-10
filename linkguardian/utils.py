from typing import List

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


def read_domain_list_file(f) -> List[str]:
    """
    Read a plain-text file that contains one domain per line.

    Parameters
    ----------
    f
        A domain list file

    Returns
    -------
    List[str]
        All domains found, preserving order of appearance.
    """
    domains: List[str] = []

    # Read the file line‑by‑line
    for raw_line in f.readlines():
        line = raw_line.strip()
        # Skip blank lines and full‑line comments (lines that start with "#")
        if not line or line.startswith("#"):
            continue

        # Strip inline comments – everything after the first "#"
        if "#" in line:
            line = line.split("#", 1)[0].strip()

        if line:
            domains.append(line)

    return domains
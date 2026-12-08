import requests

files = {
    "hosts.txt": requests.get("https://raw.githubusercontent.com/StevenBlack/hosts/refs/heads/master/hosts"),
    "tif.txt": requests.get("https://raw.githubusercontent.com/hagezi/dns-blocklists-legacy/refs/heads/main/hosts/tif.txt"),
    "ultimate.txt": requests.get("https://raw.githubusercontent.com/hagezi/dns-blocklists-legacy/refs/heads/main/hosts/ultimate.txt"),
    "ips.txt": requests.get("https://raw.githubusercontent.com/hagezi/dns-blocklists/refs/heads/main/ips/tif.txt")
}

for i, j in files.items():
    with open(i, mode="wb") as file:
        file.write(j.content)

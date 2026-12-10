import requests

files = {
    "hosts.txt": requests.get("https://raw.githubusercontent.com/StevenBlack/hosts/refs/heads/master/hosts"),
    "tif.txt": requests.get("https://raw.githubusercontent.com/hagezi/dns-blocklists-legacy/refs/heads/main/hosts/tif.txt"),
    "ultimate.txt": requests.get("https://raw.githubusercontent.com/hagezi/dns-blocklists-legacy/refs/heads/main/hosts/ultimate.txt"),
    "ips.txt": requests.get("https://raw.githubusercontent.com/hagezi/dns-blocklists/refs/heads/main/ips/tif.txt"),
    "url_shorteners.txt": requests.get("https://raw.githubusercontent.com/PeterDaveHello/url-shorteners/refs/heads/master/list")
}

for i, j in files.items():
    with open(i, mode="wb") as file:
        if i == "ips.txt":
            for k in j.content.decode().splitlines():
                k = k.strip()
                if not k or k.startswith("#"):
                    continue
                file.write(f"0.0.0.0 {k}\n".encode())
        else:
            file.write(j.content)

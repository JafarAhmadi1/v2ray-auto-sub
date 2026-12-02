import base64
import csv
import json
import re
import socket
import sys
import urllib.parse
import urllib.request
from pathlib import Path

# کشورهای اولویت‌دار (به ترتیب نمایش در خروجی)
PRIORITY_COUNTRIES = ["US", "CA", "DE"]
# حداکثر تعداد کانفیگ از هر دسته برای تست سرعت دقیق
MAX_PER_BUCKET_STAGE2 = 20
VALID_SCHEMES = ("vless://", "vmess://", "trojan://", "ss://", "hy2://", "hysteria2://", "tuic://")


def decode_b64_text(raw: str) -> str:
    raw = raw.strip()
    if "://" in raw:
        return raw
    for fn in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            padded = raw + "=" * (-len(raw) % 4)
            decoded = fn(padded).decode("utf-8", errors="ignore")
            if "://" in decoded:
                return decoded
        except Exception:
            pass
    return raw


def dedup_key(link: str) -> str:
    if link.startswith("vmess://"):
        body = link[8:].split("#", 1)[0].strip()
        try:
            padded = body + "=" * (-len(body) % 4)
            obj = json.loads(base64.b64decode(padded).decode("utf-8", errors="ignore"))
            obj.pop("ps", None)
            return "vmess://" + json.dumps(obj, sort_keys=True)
        except Exception:
            return link
    return link.split("#", 1)[0].strip()


def prepare_sources():
    if not Path("sources.txt").exists():
        print("sources.txt not found!")
        sys.exit(1)

    urls = [
        line.strip()
        for line in Path("sources.txt").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]

    seen = set()
    configs = []

    for url in urls:
        print(f"Fetching: {url}")
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            raw = urllib.request.urlopen(req, timeout=20).read().decode("utf-8", errors="ignore")
            text = decode_b64_text(raw)
            for line in text.splitlines():
                line = line.strip()
                if line.startswith(VALID_SCHEMES):
                    key = dedup_key(line)
                    if key not in seen:
                        seen.add(key)
                        configs.append(line)
        except Exception as e:
            print(f"Failed to fetch {url}: {e}")

    Path("raw_configs.txt").write_text("\n".join(configs), encoding="utf-8")
    print(f"Total unique configs prepared: {len(configs)}")


def extract_host(link: str) -> str:
    try:
        if link.startswith("vmess://"):
            body = link[8:].split("#", 1)[0].strip()
            padded = body + "=" * (-len(body) % 4)
            obj = json.loads(base64.b64decode(padded).decode("utf-8", errors="ignore"))
            return str(obj.get("add", "")).strip()
        parsed = urllib.parse.urlsplit(link)
        return (parsed.hostname or "").strip()
    except Exception:
        return ""


def geoip_fallback(hosts: list[str]) -> dict[str, str]:
    socket.setdefaulttimeout(2)
    host_to_ip = {}
    unique_ips = []
    seen_ips = set()

    for h in set(hosts):
        if not h:
            continue
        try:
            ip = socket.gethostbyname(h)
            host_to_ip[h] = ip
            if ip not in seen_ips:
                seen_ips.add(ip)
                unique_ips.append(ip)
        except Exception:
            pass

    ip_to_cc = {}
    for i in range(0, len(unique_ips), 100):
        batch = unique_ips[i : i + 100]
        try:
            payload = json.dumps(batch).encode("utf-8")
            req = urllib.request.Request(
                "http://ip-api.com/batch?fields=query,countryCode",
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            resp = urllib.request.urlopen(req, timeout=15).read().decode("utf-8")
            for item in json.loads(resp):
                q = item.get("query")
                cc = item.get("countryCode")
                if q and cc:
                    ip_to_cc[q] = cc.upper()
        except Exception as e:
            print(f"GeoIP batch error: {e}")

    return {h: ip_to_cc.get(ip, "UN") for h, ip in host_to_ip.items()}


def parse_csv(filename: str) -> list[dict]:
    if not Path(filename).exists():
        return []
    rows = []
    with open(filename, "r", encoding="utf-8", errors="ignore") as f:
        reader = csv.DictReader(f)
        for r in reader:
            norm = {k.strip().lower(): (v or "").strip() for k, v in r.items() if k}
            if norm.get("status", "").lower() != "passed":
                continue
            link = norm.get("link", "")
            if not link.startswith(VALID_SCHEMES):
                continue
            try:
                delay = int(float(norm.get("delay") or norm.get("latency") or 0))
            except ValueError:
                delay = 9999
            try:
                dl = float(norm.get("download", 0) or 0)
            except ValueError:
                dl = 0.0
            loc_raw = norm.get("location", "")
            m = re.match(r"^([A-Z]{2})\b", loc_raw.upper())
            cc = m.group(1) if m else ""
            if cc in ("XX", "NA", ""):
                cc = ""
            rows.append({"link": link, "delay": delay, "download": dl, "cc": cc})
    return rows


def resolve_countries(rows: list[dict]):
    missing_hosts = [extract_host(r["link"]) for r in rows if not r["cc"]]
    if missing_hosts:
        geo_map = geoip_fallback(missing_hosts)
        for r in rows:
            if not r["cc"]:
                h = extract_host(r["link"])
                r["cc"] = geo_map.get(h, "UN")


def select_candidates():
    rows = parse_csv("alive.csv")
    if not rows:
        print("No passed configs in alive.csv")
        Path("candidates.txt").write_text("", encoding="utf-8")
        return

    resolve_countries(rows)
    rows.sort(key=lambda x: x["delay"])

    buckets = {cc: [] for cc in PRIORITY_COUNTRIES}
    buckets["OTHER"] = []

    for r in rows:
        cc = r["cc"]
        if cc in buckets:
            if len(buckets[cc]) < MAX_PER_BUCKET_STAGE2:
                buckets[cc].append(r["link"])
        else:
            if len(buckets["OTHER"]) < MAX_PER_BUCKET_STAGE2:
                buckets["OTHER"].append(r["link"])

    selected = []
    for key in PRIORITY_COUNTRIES + ["OTHER"]:
        selected.extend(buckets[key])

    Path("candidates.txt").write_text("\n".join(selected), encoding="utf-8")
    print(
        f"Selected for speedtest -> US:{len(buckets['US'])}, CA:{len(buckets['CA'])}, "
        f"DE:{len(buckets['DE'])}, OTHER:{len(buckets['OTHER'])}"
    )


def iso_to_flag(cc: str) -> str:
    if len(cc) == 2 and cc.isalpha() and cc != "UN":
        return chr(0x1F1E6 + ord(cc[0].upper()) - 65) + chr(0x1F1E6 + ord(cc[1].upper()) - 65)
    return "🌐"


def rename_link(link: str, new_name: str) -> str:
    if link.startswith("vmess://"):
        body = link[8:].split("#", 1)[0].strip()
        try:
            padded = body + "=" * (-len(body) % 4)
            obj = json.loads(base64.b64decode(padded).decode("utf-8", errors="ignore"))
            obj["ps"] = new_name
            encoded = base64.b64encode(
                json.dumps(obj, ensure_ascii=False).encode("utf-8")
            ).decode("utf-8")
            return "vmess://" + encoded
        except Exception:
            return link
    base_part = link.split("#", 1)[0]
    return f"{base_part}#{urllib.parse.quote(new_name, safe='')}"


def build_outputs():
    rows = parse_csv("tested.csv")
    if not rows:
        print("tested.csv empty, falling back to alive.csv")
        rows = parse_csv("alive.csv")

    if not rows:
        print("No working configs found.")
        return

    resolve_countries(rows)

    grouped = {cc: [] for cc in PRIORITY_COUNTRIES}
    grouped["OTHER"] = []
    for r in rows:
        cc = r["cc"]
        if cc in grouped:
            grouped[cc].append(r)
        else:
            grouped["OTHER"].append(r)

    # مرتب‌سازی هر گروه: اول بیشترین سرعت دانلود، سپس کمترین پینگ
    for key in grouped:
        grouped[key].sort(key=lambda x: (-x["download"], x["delay"]))

    def format_list(items: list[dict]) -> list[str]:
        out = []
        for idx, item in enumerate(items, 1):
            cc = item["cc"]
            flag = iso_to_flag(cc)
            if item["download"] > 0:
                name = f"{flag} {cc} #{idx} | ⚡ {item['download']:.1f} Mbps | 📶 {item['delay']}ms"
            else:
                name = f"{flag} {cc} #{idx} | 📶 {item['delay']}ms"
            out.append(rename_link(item["link"], name))
        return out

    subs_dir = Path("subs")
    subs_dir.mkdir(exist_ok=True)

    us_links = format_list(grouped["US"])
    ca_links = format_list(grouped["CA"])
    de_links = format_list(grouped["DE"])
    other_links = format_list(grouped["OTHER"])

    priority_links = us_links + ca_links + de_links
    all_links = priority_links + other_links

    (subs_dir / "us.txt").write_text("\n".join(us_links), encoding="utf-8")
    (subs_dir / "ca.txt").write_text("\n".join(ca_links), encoding="utf-8")
    (subs_dir / "de.txt").write_text("\n".join(de_links), encoding="utf-8")
    (subs_dir / "others.txt").write_text("\n".join(other_links), encoding="utf-8")
    (subs_dir / "priority.txt").write_text("\n".join(priority_links), encoding="utf-8")
    (subs_dir / "all.txt").write_text("\n".join(all_links), encoding="utf-8")

    print(f"Done! US={len(us_links)}, CA={len(ca_links)}, DE={len(de_links)}, Others={len(other_links)}")


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "prepare":
        prepare_sources()
    elif cmd == "select":
        select_candidates()
    elif cmd == "build":
        build_outputs()
    else:
        print("Usage: python3 process.py [prepare|select|build]")

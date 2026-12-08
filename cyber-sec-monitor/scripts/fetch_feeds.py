#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SecPulse Monitor - Multi-Source Cybersecurity, Vulnerability & Data Breach Collector
Zero-dependency Python 3 stdlib collector designed for local use & GitHub Actions.
Outputs static JSON to ../data/feeds.json.
"""

from __future__ import annotations

import concurrent.futures
import datetime as dt
import email.utils
import gzip
import html
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT_DIR / "data"
OUTPUT_FILE = DATA_DIR / "feeds.json"

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/128.0.0.0 Safari/537.36 SecPulseMonitor/1.0"
)
REQUEST_TIMEOUT = 20
MAX_ITEMS_TOTAL = 500

CVE_REGEX = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
TAG_STRIP_REGEX = re.compile(r"<[^>]+>")
WHITESPACE_REGEX = re.compile(r"\s+")

BREACH_KEYWORDS = [
    "data breach", "databreach", "leaked", "data leak", "ransomware", "extortion",
    "stolen data", "exposed database", "million records", "gdpr", "hipaa",
    "personal data", "pii", "dark web", "credential", "infostealer",
    "数据泄露", "数据安全", "勒索软件", "勒索病毒", "暗网", "拖库", "隐私合规",
    "个人信息", "合规通报", "监管处罚", "网信办", "工信部", "泄露事件", "数据库暴露",
]

CRITICAL_KEYWORDS = [
    "zero-day", "0-day", "0day", "actively exploited", "in the wild",
    "unauthenticated rce", "pre-auth rce", "remote code execution",
    "wormable", "supply chain attack",
    "在野利用", "0day", "零日漏洞", "远程代码执行", "未授权远程", "供应链攻击",
]

HIGH_KEYWORDS = [
    "privilege escalation", "authentication bypass", "auth bypass", "sql injection",
    "command injection", "arbitrary file", "backdoor", "critical vulnerability",
    "poc released", "exploit available", "deserialization",
    "权限提升", "提权", "认证绕过", "命令注入", "SQL注入", "反序列化", "后门", "高危漏洞", "漏洞复现", "poc",
]

TOPIC_RULES: list[tuple[str, list[str]]] = [
    ("0-Day / 在野利用", ["0-day", "zero-day", "0day", "in the wild", "actively exploited", "在野", "零日"]),
    ("RCE / 远程执行", ["remote code execution", " rce", "command injection", "代码执行", "命令执行", "命令注入"]),
    ("勒索软件", ["ransomware", "lockbit", "cl0p", "akira", "blackcat", "ransomhub", "medusalocker", "qilin", "勒索"]),
    ("数据泄露", ["data breach", "data leak", "exposed database", "million records", "pwned", "数据泄露", "拖库", "暗网"]),
    ("合规与监管", ["gdpr", "hipaa", "compliance", "regulator", "nis2", "dora", "数据安全法", "隐私合规", "通报", "监管", "网信"]),
    ("供应链安全", ["supply chain", "npm", "pypi", "rubygems", "crates.io", "github actions", "恶意包", "供应链", "开源安全"]),
    ("APT / 威胁组织", ["apt", "lazarus", "volt typhoon", "salt typhoon", "fancy bear", "sandworm", "state-sponsored", "黑客组织"]),
    ("AI 安全", ["llm", "genai", "prompt injection", "openai", "chatgpt", "ai model", "大模型", "提示词注入"]),
    ("云与容器", ["kubernetes", "k8s", "docker", "aws", "azure", "gcp", "cloud", "云安全", "容器"]),
    ("终端与系统", ["windows", "linux", "kernel", "macos", "android", "ios", "内核", "微软补丁"]),
    ("网络与边界设备", ["fortinet", "fortios", "ivanti", "palo alto", "cisco", "sonicwall", "citrix", "f5", "vpn", "防火墙", "路由器"]),
]

# ISO-2 Country Code -> (Display Label, Macro Region Bucket)
# Buckets: CN (中国), NA (美国/北美), EU (欧洲/英国), JP_KR (日韩), APAC (亚太其他), OTHER (中东/俄乌/拉美/其他), GLOBAL (全球通用)
ISO_COUNTRY_MAP: dict[str, tuple[str, str]] = {
    "CN": ("🇨🇳 中国", "CN"),
    "HK": ("🇭🇰 中国香港", "CN"),
    "TW": ("🇹🇼 中国台湾", "CN"),
    "MO": ("🇲🇴 中国澳门", "CN"),
    "US": ("🇺🇸 美国", "NA"),
    "CA": ("🇨🇦 加拿大", "NA"),
    "GB": ("🇬🇧 英国", "EU"),
    "UK": ("🇬🇧 英国", "EU"),
    "DE": ("🇩🇪 德国", "EU"),
    "FR": ("🇫🇷 法国", "EU"),
    "IT": ("🇮🇹 意大利", "EU"),
    "ES": ("🇪🇸 西班牙", "EU"),
    "NL": ("🇳🇱 荷兰", "EU"),
    "SE": ("🇸🇪 瑞典", "EU"),
    "CH": ("🇨🇭 瑞士", "EU"),
    "PL": ("🇵🇱 波兰", "EU"),
    "BE": ("🇧🇪 比利时", "EU"),
    "AT": ("🇦🇹 奥地利", "EU"),
    "IE": ("🇮🇪 爱尔兰", "EU"),
    "DK": ("🇩🇰 丹麦", "EU"),
    "NO": ("🇳🇴 挪威", "EU"),
    "FI": ("🇫🇮 芬兰", "EU"),
    "PT": ("🇵🇹 葡萄牙", "EU"),
    "CZ": ("🇨🇿 捷克", "EU"),
    "RO": ("🇷🇴 罗马尼亚", "EU"),
    "GR": ("🇬🇷 希腊", "EU"),
    "EU": ("🇪🇺 欧盟", "EU"),
    "JP": ("🇯🇵 日本", "JP_KR"),
    "KR": ("🇰🇷 韩国", "JP_KR"),
    "KP": ("🇰🇵 朝鲜", "JP_KR"),
    "SG": ("🇸🇬 新加坡", "APAC"),
    "AU": ("🇦🇺 澳大利亚", "APAC"),
    "NZ": ("🇳🇿 新西兰", "APAC"),
    "IN": ("🇮🇳 印度", "APAC"),
    "ID": ("🇮🇩 印尼", "APAC"),
    "MY": ("🇲🇾 马来西亚", "APAC"),
    "TH": ("🇹🇭 泰国", "APAC"),
    "VN": ("🇻🇳 越南", "APAC"),
    "PH": ("🇵🇭 菲律宾", "APAC"),
    "PK": ("🇵🇰 巴基斯坦", "APAC"),
    "RU": ("🇷🇺 俄罗斯", "OTHER"),
    "UA": ("🇺🇦 乌克兰", "OTHER"),
    "IL": ("🇮🇱 以色列", "OTHER"),
    "IR": ("🇮🇷 伊朗", "OTHER"),
    "AE": ("🇦🇪 阿联酋", "OTHER"),
    "SA": ("🇸🇦 沙特", "OTHER"),
    "TR": ("🇹🇷 土耳其", "OTHER"),
    "BR": ("🇧🇷 巴西", "OTHER"),
    "MX": ("🇲🇽 墨西哥", "OTHER"),
    "AR": ("🇦🇷 阿根廷", "OTHER"),
    "CL": ("🇨🇱 智利", "OTHER"),
    "CO": ("🇨🇴 哥伦比亚", "OTHER"),
    "ZA": ("🇿🇦 南非", "OTHER"),
    "EG": ("🇪🇬 埃及", "OTHER"),
}

TLD_COUNTRY_MAP: dict[str, str] = {
    ".cn": "CN", ".hk": "HK", ".tw": "TW", ".mo": "MO",
    ".uk": "GB", ".de": "DE", ".fr": "FR", ".it": "IT", ".es": "ES",
    ".nl": "NL", ".se": "SE", ".ch": "CH", ".pl": "PL", ".be": "BE",
    ".ie": "IE", ".at": "AT", ".dk": "DK", ".no": "NO", ".fi": "FI",
    ".eu": "EU", ".jp": "JP", ".kr": "KR", ".sg": "SG", ".au": "AU",
    ".nz": "NZ", ".in": "IN", ".id": "ID", ".my": "MY", ".th": "TH",
    ".vn": "VN", ".ph": "PH", ".ca": "CA", ".gov": "US", ".mil": "US",
    ".ru": "RU", ".ua": "UA", ".il": "IL", ".ir": "IR", ".ae": "AE",
    ".sa": "SA", ".tr": "TR", ".br": "BR", ".mx": "MX", ".ar": "AR",
    ".za": "ZA",
}

GEO_TEXT_RULES: list[tuple[str, str, re.Pattern[str]]] = [
    (
        "🇨🇳 中国",
        "CN",
        re.compile(
            r"(\bchina\b|\bchinese\b|\bbeijing\b|\bshanghai\b|中国|国内|网信办|工信部|公安部|护网|国家信息安全|"
            r"用友|\byonyou\b|致远|\bseeyon\b|泛微|\bweaver\b|e-cology|金蝶|\bkingdee\b|若依|\bruoyi\b|禅道|\bzentao\b|"
            r"深信服|\bsangfor\b|奇安信|绿盟|启明星辰|安恒|天融信|华为|\bhuawei\b|海康|\bhikvision\b|大华|\bdahua\b|"
            r"阿里云|腾讯云|微信|钉钉|飞书|达梦|人大金仓|宝塔面板|\bjeecg\b|\bfastjson\b|\bthinkphp\b)",
            re.I,
        ),
    ),
    ("🇭🇰 中国香港", "CN", re.compile(r"(\bhong\s+kong\b|香港)", re.I)),
    ("🇹🇼 中国台湾", "CN", re.compile(r"(\btaiwan\b|\btaiwanese\b|台湾)", re.I)),
    (
        "🇺🇸 美国",
        "NA",
        re.compile(
            r"(\bu\.s\.(?!\s*dollar)|\bunited\s+states\b|\bamerican\b|\busa\b|\bfbi\b|\bnsa\b|\bdoj\b|\bftc\b|"
            r"\bhipaa\b|\bpentagon\b|\bwhite\s+house\b|美国|五角大楼|美国联邦)",
            re.I,
        ),
    ),
    ("🇨🇦 加拿大", "NA", re.compile(r"(\bcanada\b|\bcanadian\b|加拿大)", re.I)),
    ("🇪🇺 欧盟", "EU", re.compile(r"(\beuropean\s+union\b|\beurope\b|\bgdpr\b|\bnis2\b|\benisa\b|\beuropol\b|欧盟|欧洲)", re.I)),
    ("🇬🇧 英国", "EU", re.compile(r"(\bu\.k\.|\bunited\s+kingdom\b|\bbritish\b|\bbritain\b|\bnhs\b|\bncsc\b|英国)", re.I)),
    ("🇩🇪 德国", "EU", re.compile(r"(\bgermany\b|\bgerman\b|\bbsi\b|德国)", re.I)),
    ("🇫🇷 法国", "EU", re.compile(r"(\bfrance\b|\bfrench\b|\banssi\b|法国)", re.I)),
    ("🇮🇹 意大利", "EU", re.compile(r"(\bitaly\b|\bitalian\b|意大利)", re.I)),
    ("🇪🇸 西班牙", "EU", re.compile(r"(\bspain\b|\bspanish\b|西班牙)", re.I)),
    ("🇳🇱 荷兰", "EU", re.compile(r"(\bnetherlands\b|\bdutch\b|荷兰)", re.I)),
    ("🇯🇵 日本", "JP_KR", re.compile(r"(\bjapan\b|\bjapanese\b|\bjpcert\b|日本)", re.I)),
    ("🇰🇷 韩国", "JP_KR", re.compile(r"(\bsouth\s+korea\b|\bkorean\b|\bkisa\b|韩国)", re.I)),
    ("🇰🇵 朝鲜", "JP_KR", re.compile(r"(\bnorth\s+korea\b|\bdprk\b|\blazarus\b|\bkimsuky\b|朝鲜)", re.I)),
    ("🇸🇬 新加坡", "APAC", re.compile(r"(\bsingapore\b|\bsingaporean\b|新加坡)", re.I)),
    ("🇦🇺 澳大利亚", "APAC", re.compile(r"(\baustralia\b|\baustralian\b|澳大利亚|澳洲)", re.I)),
    ("🇮🇳 印度", "APAC", re.compile(r"(\bindia\b|\bindian\b|\bcert-in\b|印度)", re.I)),
    ("🌏 东南亚", "APAC", re.compile(r"(\basean\b|\bindonesia\b|\bmalaysia\b|\bthailand\b|\bvietnam\b|\bphilippines\b|东南亚|印尼|马来西亚|泰国|越南|菲律宾)", re.I)),
    ("🇷🇺 俄罗斯", "OTHER", re.compile(r"(\brussia\b|\brussian\b|\bfancy\s+bear\b|\bsandworm\b|俄罗斯)", re.I)),
    ("🇺🇦 乌克兰", "OTHER", re.compile(r"(\bukraine\b|\bukrainian\b|乌克兰)", re.I)),
    ("🇮🇱 以色列", "OTHER", re.compile(r"(\bisrael\b|\bisraeli\b|以色列)", re.I)),
    ("🇮🇷 伊朗", "OTHER", re.compile(r"(\biran\b|\biranian\b|伊朗)", re.I)),
    ("🇧🇷 巴西", "OTHER", re.compile(r"(\bbrazil\b|\bbrazilian\b|巴西)", re.I)),
]


def enrich_item_geography(item: dict[str, Any]) -> None:
    """Infer affected countries and macro regions for an item."""
    countries: list[str] = []
    regions: list[str] = []

    def add_geo(label: str, bucket: str) -> None:
        if label and label not in countries:
            countries.append(label)
        if bucket and bucket not in regions:
            regions.append(bucket)

    # 1. Explicit ISO-2 country code (e.g. Ransomware.live)
    iso_code = str(item.get("country_code") or "").strip().upper()
    if iso_code and len(iso_code) == 2:
        if iso_code in ISO_COUNTRY_MAP:
            lbl, bkt = ISO_COUNTRY_MAP[iso_code]
            add_geo(lbl, bkt)
        else:
            add_geo(f"🌍 {iso_code}", "OTHER")

    # 2. Domain ccTLD check (e.g. HIBP or Ransomware victim domain)
    vendor_or_domain = str(item.get("vendor") or "").strip().lower()
    if "." in vendor_or_domain and " " not in vendor_or_domain:
        host = vendor_or_domain.split("/")[0]
        for tld, mapped_iso in TLD_COUNTRY_MAP.items():
            if host.endswith(tld):
                lbl, bkt = ISO_COUNTRY_MAP[mapped_iso]
                add_geo(lbl, bkt)
                break

    # 3. Text & vendor ecosystem detection (strip boilerplate CISA action text to avoid false US match)
    title_txt = str(item.get("title") or "").replace("[CISA KEV]", "")
    summary_txt = str(item.get("summary") or "").split("CISA 限期修复日:")[0]
    haystack = f"{title_txt} {summary_txt} {item.get('vendor') or ''}"

    for label, bucket, pattern in GEO_TEXT_RULES:
        if pattern.search(haystack):
            add_geo(label, bucket)

    # 4. Default to Global if universal software/component vulnerability or general tech intel
    if not regions:
        countries = ["🌐 全球通用"]
        regions = ["GLOBAL"]

    item["countries"] = countries[:3]
    item["regions"] = regions


def make_ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


SSL_CTX = make_ssl_context()


def http_request(
    url: str,
    method: str = "GET",
    body: bytes | None = None,
    extra_headers: dict[str, str] | None = None,
    timeout: int = REQUEST_TIMEOUT,
) -> bytes:
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/json, application/xml, text/xml, application/rss+xml, application/atom+xml, */*;q=0.8",
        "Accept-Language": "zh-CN,zh;q=0.9,en-US;q=0.8,en;q=0.7",
    }
    if extra_headers:
        headers.update(extra_headers)
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout, context=SSL_CTX) as resp:
        raw = resp.read()
        if raw[:2] == b"\x1f\x8b":
            raw = gzip.decompress(raw)
        return raw


def clean_html_text(raw: str | None, max_len: int = 380) -> str:
    if not raw:
        return ""
    unescaped = html.unescape(raw)
    stripped = TAG_STRIP_REGEX.sub(" ", unescaped)
    unescaped_again = html.unescape(stripped)
    compact = WHITESPACE_REGEX.sub(" ", unescaped_again).strip()
    if len(compact) > max_len:
        return compact[: max_len - 1].rstrip() + "…"
    return compact


def parse_any_date(raw: str | None) -> dt.datetime:
    now = dt.datetime.now(dt.timezone.utc)
    if not raw:
        return now
    text = raw.strip()
    if not text:
        return now

    try:
        parsed_rfc = email.utils.parsedate_to_datetime(text)
        if parsed_rfc is not None:
            if parsed_rfc.tzinfo is None:
                parsed_rfc = parsed_rfc.replace(tzinfo=dt.timezone.utc)
            return parsed_rfc.astimezone(dt.timezone.utc)
    except Exception:
        pass

    iso_candidate = text.replace("Z", "+00:00")
    try:
        parsed_iso = dt.datetime.fromisoformat(iso_candidate)
        if parsed_iso.tzinfo is None:
            parsed_iso = parsed_iso.replace(tzinfo=dt.timezone.utc)
        return parsed_iso.astimezone(dt.timezone.utc)
    except Exception:
        pass

    for fmt in (
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%Y/%m/%d %H:%M:%S",
        "%Y-%m-%d",
        "%a, %d %b %Y %H:%M:%S %Z",
    ):
        try:
            parsed = dt.datetime.strptime(text, fmt)
            return parsed.replace(tzinfo=dt.timezone.utc)
        except Exception:
            continue

    return now


def extract_cves(text: str) -> list[str]:
    found = {m.upper() for m in CVE_REGEX.findall(text or "")}
    return sorted(found)


def extract_tags(title: str, summary: str, extra_tags: list[str] | None = None) -> list[str]:
    haystack = f"{title} {summary}".lower()
    tags: list[str] = []
    if extra_tags:
        for t in extra_tags:
            if t and t not in tags:
                tags.append(t)
    for label, keywords in TOPIC_RULES:
        if any(kw in haystack for kw in keywords):
            if label not in tags:
                tags.append(label)
    return tags[:6]


def score_to_severity(score: float | None, is_kev: bool = False) -> str:
    if score is not None:
        if score >= 9.0:
            return "critical"
        if score >= 7.0:
            return "high"
        if score >= 4.0:
            return "medium"
        if score > 0:
            return "low"
    if is_kev:
        return "critical"
    return "info"


def infer_news_severity(title: str, summary: str, cves: list[str], is_kev: bool) -> str:
    if is_kev:
        return "critical"
    haystack = f"{title} {summary}".lower()
    if any(k in haystack for k in CRITICAL_KEYWORDS):
        return "critical"
    if any(k in haystack for k in HIGH_KEYWORDS) or len(cves) > 0:
        return "high"
    if any(k in haystack for k in BREACH_KEYWORDS):
        return "high"
    return "info"


def is_breach_or_compliance(title: str, summary: str, tags: list[str]) -> bool:
    if "数据泄露" in tags or "勒索软件" in tags or "合规与监管" in tags:
        return True
    haystack = f"{title} {summary}".lower()
    return any(k in haystack for k in BREACH_KEYWORDS)


# ============================================================================
# 1. Official Vulnerability Databases (CISA KEV, NVD CVE, GitHub Advisories)
# ============================================================================

def fetch_cisa_kev() -> tuple[list[dict[str, Any]], set[str], dict[str, Any]]:
    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    meta = {
        "id": "cisa_kev",
        "name": "CISA KEV (在野利用漏洞库)",
        "category": "vuln_db",
        "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
    }
    try:
        raw = http_request(url, timeout=22)
        payload = json.loads(raw.decode("utf-8", errors="replace"))
        vulns = payload.get("vulnerabilities", [])
        kev_set = {str(v.get("cveID", "")).upper() for v in vulns if v.get("cveID")}

        vulns_sorted = sorted(vulns, key=lambda x: x.get("dateAdded", ""), reverse=True)[:40]
        items: list[dict[str, Any]] = []
        for v in vulns_sorted:
            cve_id = str(v.get("cveID", "")).upper()
            vendor = v.get("vendorProject", "")
            product = v.get("product", "")
            vuln_name = v.get("vulnerabilityName", "")
            desc = v.get("shortDescription", "")
            action = v.get("requiredAction", "")
            due_date = v.get("dueDate", "")
            ransomware = v.get("knownRansomwareCampaignUse", "Unknown")
            date_added = v.get("dateAdded", "")

            title = f"[CISA KEV] {cve_id} — {vuln_name or f'{vendor} {product}'}"
            summary_parts = [desc]
            if action:
                summary_parts.append(f"修复建议: {action}")
            if due_date:
                summary_parts.append(f"CISA 限期修复日: {due_date}")
            summary = clean_html_text(" ".join(summary_parts), 420)

            extra_tags = ["0-Day / 在野利用"]
            if ransomware == "Known":
                extra_tags.append("勒索软件")
            if vendor:
                extra_tags.append(vendor)

            tags = extract_tags(title, summary, extra_tags)
            cats = ["vuln_db"]
            if is_breach_or_compliance(title, summary, tags):
                cats.append("data_breach")

            pub_dt = parse_any_date(date_added)
            nvd_link = f"https://nvd.nist.gov/vuln/detail/{cve_id}" if cve_id else meta["url"]

            items.append({
                "id": f"kev-{cve_id}",
                "title": title,
                "summary": summary,
                "url": nvd_link,
                "source_id": meta["id"],
                "source_name": meta["name"],
                "primary_category": "vuln_db",
                "categories": cats,
                "published_at": pub_dt.isoformat(),
                "severity": "critical",
                "cvss": None,
                "kev": True,
                "cves": [cve_id] if cve_id else [],
                "vendor": f"{vendor} {product}".strip(),
                "tags": tags,
            })

        return items, kev_set, {**meta, "status": "ok", "count": len(items), "total_kev_catalog": len(kev_set)}
    except Exception as exc:
        return [], set(), {**meta, "status": "error", "error": str(exc), "count": 0}


def fetch_nvd_recent_cves(kev_set: set[str]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    meta = {"id": "nvd_cve", "name": "NIST NVD 官方漏洞库", "category": "vuln_db", "url": "https://nvd.nist.gov/"}
    try:
        now = dt.datetime.now(dt.timezone.utc)
        start = now - dt.timedelta(days=3)
        params = urllib.parse.urlencode({
            "pubStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "pubEndDate": now.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "resultsPerPage": "120",
        })
        url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?{params}"
        raw = http_request(url, timeout=28)
        payload = json.loads(raw.decode("utf-8", errors="replace"))
        vulns = payload.get("vulnerabilities", [])

        items: list[dict[str, Any]] = []
        for entry in vulns:
            cve_obj = entry.get("cve", {})
            cve_id = str(cve_obj.get("id", "")).upper()
            if not cve_id or cve_obj.get("vulnStatus") == "Rejected":
                continue

            descriptions = cve_obj.get("descriptions", [])
            desc_en = next((d.get("value", "") for d in descriptions if d.get("lang") == "en"), "")
            desc_zh = next((d.get("value", "") for d in descriptions if d.get("lang", "").startswith("zh")), "")
            desc = clean_html_text(desc_zh or desc_en, 400)

            metrics = cve_obj.get("metrics", {})
            cvss_score: float | None = None
            vector_str = ""
            for metric_key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                metric_list = metrics.get(metric_key)
                if metric_list and isinstance(metric_list, list):
                    cvss_data = metric_list[0].get("cvssData", {})
                    if cvss_data.get("baseScore") is not None:
                        cvss_score = float(cvss_data["baseScore"])
                        vector_str = cvss_data.get("vectorString", "")
                        break

            cwes: list[str] = []
            for w in cve_obj.get("weaknesses", []):
                for wd in w.get("description", []):
                    val = wd.get("value", "")
                    if val.startswith("CWE-") and val not in cwes and val != "CWE-noinfo":
                        cwes.append(val)

            is_kev = cve_id in kev_set or (cve_obj.get("cisaExploitAdd") is not None)
            severity = score_to_severity(cvss_score, is_kev)
            if severity == "info":
                severity = infer_news_severity(cve_id, desc, [cve_id], is_kev)

            short_headline = desc[:95] + ("…" if len(desc) > 95 else "")
            title = f"{cve_id}: {short_headline}"
            pub_dt = parse_any_date(cve_obj.get("published"))

            extra_tags = cwes[:2]
            if is_kev:
                extra_tags.insert(0, "0-Day / 在野利用")
            tags = extract_tags(title, desc, extra_tags)

            items.append({
                "id": f"nvd-{cve_id}",
                "title": title,
                "summary": desc,
                "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                "source_id": meta["id"],
                "source_name": meta["name"],
                "primary_category": "vuln_db",
                "categories": ["vuln_db"],
                "published_at": pub_dt.isoformat(),
                "severity": severity,
                "cvss": cvss_score,
                "cvss_vector": vector_str,
                "kev": is_kev,
                "cves": [cve_id],
                "tags": tags,
            })

        items.sort(key=lambda x: ((x.get("cvss") or 0.0) >= 7.0, x["published_at"]), reverse=True)
        items = items[:55]
        return items, {**meta, "status": "ok", "count": len(items)}
    except Exception as exc:
        return [], {**meta, "status": "error", "error": str(exc), "count": 0}


def fetch_github_advisories(kev_set: set[str]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    meta = {"id": "ghsa", "name": "GitHub Security Advisories", "category": "vuln_db", "url": "https://github.com/advisories"}
    try:
        url = "https://api.github.com/advisories?per_page=35&type=reviewed"
        headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
        gh_token = os.environ.get("GITHUB_TOKEN", "").strip()
        if gh_token:
            headers["Authorization"] = f"Bearer {gh_token}"

        raw = http_request(url, extra_headers=headers, timeout=20)
        advisories = json.loads(raw.decode("utf-8", errors="replace"))
        items: list[dict[str, Any]] = []

        for adv in advisories:
            ghsa_id = adv.get("ghsa_id", "")
            cve_id = (adv.get("cve_id") or "").upper()
            summary_title = adv.get("summary") or ghsa_id
            desc = clean_html_text(adv.get("description") or summary_title, 380)
            html_url = adv.get("html_url") or meta["url"]
            sev_raw = (adv.get("severity") or "medium").lower()
            if sev_raw == "moderate":
                sev_raw = "medium"

            cvss_obj = adv.get("cvss") or {}
            cvss_score = float(cvss_obj["score"]) if cvss_obj.get("score") is not None else None

            ecosystems: list[str] = []
            packages: list[str] = []
            for vuln in adv.get("vulnerabilities") or []:
                pkg = vuln.get("package") or {}
                eco = pkg.get("ecosystem")
                name = pkg.get("name")
                if eco and eco not in ecosystems:
                    ecosystems.append(eco)
                if name and name not in packages:
                    packages.append(name)

            cves = [cve_id] if cve_id else extract_cves(f"{summary_title} {desc}")
            is_kev = any(c in kev_set for c in cves)
            severity = (
                "critical"
                if is_kev
                else (sev_raw if sev_raw in ("critical", "high", "medium", "low") else score_to_severity(cvss_score, is_kev))
            )

            prefix = f"{cve_id} ({ghsa_id})" if cve_id else ghsa_id
            pkg_prefix = f"[{', '.join(packages[:2])}] " if packages else ""
            title = f"{pkg_prefix}{summary_title} — {prefix}"

            extra_tags = [f"生态:{e}" for e in ecosystems[:2]]
            if is_kev:
                extra_tags.insert(0, "0-Day / 在野利用")
            tags = extract_tags(title, desc, extra_tags)

            pub_dt = parse_any_date(adv.get("published_at"))
            items.append({
                "id": f"ghsa-{ghsa_id}",
                "title": title,
                "summary": desc,
                "url": html_url,
                "source_id": meta["id"],
                "source_name": meta["name"],
                "primary_category": "vuln_db",
                "categories": ["vuln_db"],
                "published_at": pub_dt.isoformat(),
                "severity": severity,
                "cvss": cvss_score,
                "kev": is_kev,
                "cves": cves,
                "vendor": ", ".join(packages[:3]),
                "tags": tags,
            })

        return items, {**meta, "status": "ok", "count": len(items)}
    except Exception as exc:
        return [], {**meta, "status": "error", "error": str(exc), "count": 0}


# ============================================================================
# 2. Chinese Security & Open-Source Intelligence APIs (OSCS, Anquanke)
# ============================================================================

def fetch_oscs_intelligence(kev_set: set[str]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    meta = {
        "id": "oscs",
        "name": "OSCS 开源安全情报中心",
        "category": "cn_sec",
        "url": "https://www.oscs1024.com/cm",
    }
    try:
        raw = http_request(
            "https://www.oscs1024.com/oscs/v1/intelligence/list",
            method="POST",
            body=b'{"page":1,"per_page":25}',
            extra_headers={"Content-Type": "application/json"},
            timeout=18,
        )
        payload = json.loads(raw.decode("utf-8", errors="replace"))
        rows = (payload.get("data") or {}).get("data") or []
        level_map = {"严重": "critical", "高危": "high", "中危": "medium", "低危": "low"}
        items: list[dict[str, Any]] = []

        for r in rows:
            mps = r.get("mps", "")
            title_raw = clean_html_text(r.get("title", ""), 180)
            if not title_raw:
                continue
            level_zh = r.get("level", "")
            severity = level_map.get(level_zh, "high")
            is_poc = bool(r.get("is_poc"))
            is_exp = bool(r.get("is_exp"))
            url = r.get("url") or f"https://www.oscs1024.com/hd/{mps}"
            pub_dt = parse_any_date(r.get("public_time") or r.get("created_at"))

            cves = extract_cves(title_raw)
            is_kev = any(c in kev_set for c in cves)
            if is_kev:
                severity = "critical"

            badges = [f"等级: {level_zh or '安全通告'}"]
            if mps:
                badges.append(f"编号: {mps}")
            if is_poc:
                badges.append("已公开 PoC")
            if is_exp:
                badges.append("已公开 EXP")
            summary = f"{title_raw}（{' | '.join(badges)}）"

            extra_tags = ["开源安全"]
            if is_poc or is_exp:
                extra_tags.append("公开PoC/EXP")
            if is_kev:
                extra_tags.insert(0, "0-Day / 在野利用")

            tags = extract_tags(title_raw, summary, extra_tags)
            cats = ["cn_sec", "vuln_db"]
            if is_breach_or_compliance(title_raw, summary, tags):
                cats.append("data_breach")

            items.append({
                "id": f"oscs-{mps or r.get('id')}",
                "title": f"[{level_zh or '情报'}] {title_raw}",
                "summary": summary,
                "url": url,
                "source_id": meta["id"],
                "source_name": meta["name"],
                "primary_category": "cn_sec",
                "categories": cats,
                "published_at": pub_dt.isoformat(),
                "severity": severity,
                "cvss": None,
                "kev": is_kev,
                "cves": cves,
                "tags": tags,
            })

        return items, {**meta, "status": "ok", "count": len(items)}
    except Exception as exc:
        return [], {**meta, "status": "error", "error": str(exc), "count": 0}


def fetch_anquanke_api(kev_set: set[str]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    meta = {"id": "anquanke", "name": "安全客 Anquanke", "category": "cn_sec", "url": "https://www.anquanke.com/"}
    try:
        raw = http_request("https://api.anquanke.com/data/v1/posts?size=25", timeout=18)
        payload = json.loads(raw.decode("utf-8", errors="replace"))
        posts = payload.get("data") or []
        items: list[dict[str, Any]] = []
        for p in posts:
            pid = str(p.get("id", ""))
            title = clean_html_text(p.get("title", ""), 180)
            if not title:
                continue
            summary = clean_html_text(p.get("desc", ""), 380)
            date_str = p.get("date", "")
            url = f"https://www.anquanke.com/post/id/{pid}" if pid else meta["url"]
            cves = extract_cves(f"{title} {summary}")
            is_kev = any(c in kev_set for c in cves)
            cat_name = (p.get("category_name") or "").strip()
            extra_tags = [cat_name] if cat_name else []
            if is_kev:
                extra_tags.insert(0, "0-Day / 在野利用")
            tags = extract_tags(title, summary, extra_tags)
            severity = infer_news_severity(title, summary, cves, is_kev)

            cats = ["cn_sec"]
            if is_breach_or_compliance(title, summary, tags):
                cats.append("data_breach")

            items.append({
                "id": f"anquanke-{pid or hash(title)}",
                "title": title,
                "summary": summary,
                "url": url,
                "source_id": meta["id"],
                "source_name": meta["name"],
                "primary_category": "cn_sec",
                "categories": cats,
                "published_at": parse_any_date(date_str).isoformat(),
                "severity": severity,
                "cvss": None,
                "kev": is_kev,
                "cves": cves,
                "tags": tags,
            })
        return items, {**meta, "status": "ok", "count": len(items)}
    except Exception as exc:
        return [], {**meta, "status": "error", "error": str(exc), "count": 0}


# ============================================================================
# 3. Data Breach & Ransomware Leak Trackers (HIBP, Ransomware.live)
# ============================================================================

def fetch_hibp_breaches() -> tuple[list[dict[str, Any]], dict[str, Any]]:
    meta = {
        "id": "hibp",
        "name": "Have I Been Pwned (全球数据泄露库)",
        "category": "data_breach",
        "url": "https://haveibeenpwned.com/PwnedWebsites",
    }
    try:
        raw = http_request("https://haveibeenpwned.com/api/v3/breaches", timeout=20)
        breaches = json.loads(raw.decode("utf-8", errors="replace"))
        breaches_sorted = sorted(breaches, key=lambda b: b.get("AddedDate", ""), reverse=True)[:22]
        items: list[dict[str, Any]] = []
        for b in breaches_sorted:
            name = b.get("Name", "")
            title_raw = b.get("Title", name)
            domain = b.get("Domain", "")
            pwn_count = int(b.get("PwnCount") or 0)
            breach_date = b.get("BreachDate", "")
            added_date = b.get("AddedDate", "")
            data_classes = b.get("DataClasses") or []
            desc = clean_html_text(b.get("Description", ""), 380)

            count_str = f"{pwn_count:,}" if pwn_count else "未知数量"
            title = f"[数据泄露通报] {title_raw} — 影响 {count_str} 条账户记录"
            detail_prefix = f"泄露发生日期: {breach_date} | 涉及字段: {', '.join(data_classes[:6])}。 " if data_classes else ""
            summary = clean_html_text(detail_prefix + desc, 420)

            severity = "critical" if pwn_count >= 5_000_000 else ("high" if pwn_count >= 100_000 else "medium")
            extra_tags = ["数据泄露"]
            if pwn_count >= 1_000_000:
                extra_tags.append("百万级泄露")

            pub_dt = parse_any_date(added_date)
            items.append({
                "id": f"hibp-{name}",
                "title": title,
                "summary": summary,
                "url": f"https://haveibeenpwned.com/PwnedWebsites#{name}",
                "source_id": meta["id"],
                "source_name": meta["name"],
                "primary_category": "data_breach",
                "categories": ["data_breach"],
                "published_at": pub_dt.isoformat(),
                "severity": severity,
                "cvss": None,
                "kev": False,
                "cves": [],
                "vendor": domain or title_raw,
                "tags": extract_tags(title, summary, extra_tags),
            })
        return items, {**meta, "status": "ok", "count": len(items)}
    except Exception as exc:
        return [], {**meta, "status": "error", "error": str(exc), "count": 0}


def fetch_ransomware_live() -> tuple[list[dict[str, Any]], dict[str, Any]]:
    meta = {
        "id": "ransomware_live",
        "name": "Ransomware.live (全球勒索与泄露追踪)",
        "category": "data_breach",
        "url": "https://www.ransomware.live/",
    }
    try:
        raw = http_request("https://api.ransomware.live/v2/recentvictims", timeout=20)
        victims = json.loads(raw.decode("utf-8", errors="replace"))
        items: list[dict[str, Any]] = []

        for idx, v in enumerate(victims[:28]):
            victim_name = clean_html_text(v.get("victim") or "Unknown Organization", 100)
            group = (v.get("group") or "unknown").strip()
            country = (v.get("country") or "").strip()
            sector = (v.get("activity") or "").strip()
            domain = (v.get("domain") or "").strip()
            data_size = (v.get("data_size") or "").strip()
            desc_raw = clean_html_text(v.get("description") or "", 320)
            discovered = v.get("discovered") or v.get("attackdate")
            item_url = v.get("url") or meta["url"]

            country_tag = f" [{country}]" if country else ""
            title = f"[勒索泄露预警] {victim_name}{country_tag} 遭 {group.upper()} 勒索组织披露"

            meta_bits = [f"勒索团伙: {group}"]
            if sector and sector.lower() != "not found":
                meta_bits.append(f"行业: {sector}")
            if domain:
                meta_bits.append(f"域名: {domain}")
            if data_size:
                meta_bits.append(f"泄露规模: {data_size}")
            summary = " | ".join(meta_bits) + (f" — {desc_raw}" if desc_raw else "")

            extra_tags = ["勒索软件", "数据泄露", f"团伙:{group}"]
            pub_dt = parse_any_date(discovered)
            stable_id = re.sub(r"[^a-zA-Z0-9_-]", "", f"{group}-{victim_name}")[:36] or str(idx)

            items.append({
                "id": f"rwlive-{stable_id}-{idx}",
                "title": title,
                "summary": clean_html_text(summary, 420),
                "url": item_url,
                "source_id": meta["id"],
                "source_name": meta["name"],
                "primary_category": "data_breach",
                "categories": ["data_breach"],
                "published_at": pub_dt.isoformat(),
                "severity": "high",
                "cvss": None,
                "kev": False,
                "cves": extract_cves(desc_raw),
                "vendor": domain or victim_name,
                "country_code": country,
                "tags": extract_tags(title, summary, extra_tags),
            })

        return items, {**meta, "status": "ok", "count": len(items)}
    except Exception as exc:
        return [], {**meta, "status": "error", "error": str(exc), "count": 0}


# ============================================================================
# 4. Standard RSS / Atom Feeds (ZDI, THN, Bleeping, Krebs,阿里云先知, Seebug...)
# ============================================================================

def local_tag_name(tag: str) -> str:
    return tag.split("}", 1)[-1] if "}" in tag else tag


def child_text(elem: ET.Element, names: tuple[str, ...]) -> str:
    for child in elem:
        if local_tag_name(child.tag) in names:
            if child.text and child.text.strip():
                return child.text.strip()
    return ""


def parse_rss_or_atom(xml_bytes: bytes, feed_cfg: dict[str, Any], kev_set: set[str]) -> list[dict[str, Any]]:
    text = xml_bytes.decode("utf-8", errors="replace").lstrip("\ufeff \t\r\n")
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", text)
    root = ET.fromstring(text)
    root_name = local_tag_name(root.tag).lower()

    entries: list[ET.Element] = []
    is_atom = False
    if root_name == "feed":
        is_atom = True
        entries = [e for e in root if local_tag_name(e.tag) == "entry"]
    else:
        for elem in root.iter():
            if local_tag_name(elem.tag) == "item":
                entries.append(elem)

    max_per_feed = int(feed_cfg.get("limit", 25))
    items: list[dict[str, Any]] = []

    for idx, entry in enumerate(entries[:max_per_feed]):
        title_raw = child_text(entry, ("title",))
        title = clean_html_text(title_raw, 200)
        if not title:
            continue

        link = ""
        if is_atom:
            for child in entry:
                if local_tag_name(child.tag) == "link":
                    rel = child.attrib.get("rel", "alternate")
                    href = child.attrib.get("href", "").strip()
                    if href and (rel == "alternate" or not link):
                        link = href
        else:
            link = child_text(entry, ("link", "guid"))
            if not link:
                for child in entry:
                    if local_tag_name(child.tag) == "link" and child.attrib.get("href"):
                        link = child.attrib["href"].strip()

        desc_raw = child_text(entry, ("description", "summary", "encoded", "content"))
        summary = clean_html_text(desc_raw, 380)
        date_raw = child_text(entry, ("pubDate", "published", "updated", "date"))
        pub_dt = parse_any_date(date_raw)

        feed_cats: list[str] = []
        for child in entry:
            if local_tag_name(child.tag) == "category":
                cat_txt = (child.attrib.get("term") or child.text or "").strip()
                if cat_txt and len(cat_txt) <= 24 and cat_txt not in feed_cats:
                    feed_cats.append(cat_txt)

        cves = extract_cves(f"{title} {summary}")
        is_kev = any(c in kev_set for c in cves)

        # Parse CVSS from ZDI descriptions if present (e.g. "CVSS score of 9.8")
        cvss_score: float | None = None
        m_cvss = re.search(r"CVSS(?:\s+v?[234](?:\.\d)?)?\s*(?:base\s*)?score\s*(?:of|:)?\s*(\d{1,2}\.\d)", f"{title} {summary}", re.I)
        if m_cvss:
            try:
                cvss_score = float(m_cvss.group(1))
            except ValueError:
                pass

        extra_tags: list[str] = []
        if is_kev:
            extra_tags.append("0-Day / 在野利用")
        extra_tags.extend(feed_cats[:2])
        tags = extract_tags(title, summary, extra_tags)

        if cvss_score is not None:
            severity = score_to_severity(cvss_score, is_kev)
        else:
            severity = infer_news_severity(title, summary, cves, is_kev)

        primary_cat = feed_cfg["category"]
        cats = [primary_cat]
        if primary_cat != "data_breach" and is_breach_or_compliance(title, summary, tags):
            cats.append("data_breach")

        stable_key = re.sub(r"[^a-zA-Z0-9_-]", "", (link or title)[-36:]) or str(idx)
        items.append({
            "id": f"{feed_cfg['id']}-{stable_key}-{idx}",
            "title": title,
            "summary": summary or title,
            "url": link or feed_cfg["site_url"],
            "source_id": feed_cfg["id"],
            "source_name": feed_cfg["name"],
            "primary_category": primary_cat,
            "categories": cats,
            "published_at": pub_dt.isoformat(),
            "severity": severity,
            "cvss": cvss_score,
            "kev": is_kev,
            "cves": cves,
            "tags": tags,
        })

    return items


RSS_FEEDS: list[dict[str, Any]] = [
    # Official / Disclosed Vulnerability Advisories
    {
        "id": "zdi",
        "name": "Zero Day Initiative (ZDI 漏洞通告)",
        "category": "vuln_db",
        "feed_url": "https://www.zerodayinitiative.com/rss/published/",
        "site_url": "https://www.zerodayinitiative.com/advisories/published/",
        "limit": 28,
    },
    # International Security Media
    {
        "id": "thn",
        "name": "The Hacker News",
        "category": "intl_news",
        "feed_url": "https://feeds.feedburner.com/TheHackersNews",
        "site_url": "https://thehackernews.com/",
        "limit": 28,
    },
    {
        "id": "bleeping",
        "name": "BleepingComputer",
        "category": "intl_news",
        "feed_url": "https://www.bleepingcomputer.com/feed/",
        "site_url": "https://www.bleepingcomputer.com/",
        "limit": 28,
    },
    {
        "id": "krebs",
        "name": "Krebs on Security",
        "category": "intl_news",
        "feed_url": "https://krebsonsecurity.com/feed/",
        "site_url": "https://krebsonsecurity.com/",
        "limit": 18,
    },
    {
        "id": "darkreading",
        "name": "Dark Reading",
        "category": "intl_news",
        "feed_url": "https://www.darkreading.com/rss.xml",
        "site_url": "https://www.darkreading.com/",
        "limit": 24,
    },
    {
        "id": "sans_isc",
        "name": "SANS Internet Storm Center",
        "category": "intl_news",
        "feed_url": "https://isc.sans.edu/rssfeed_full.xml",
        "site_url": "https://isc.sans.edu/",
        "limit": 18,
    },
    # Chinese Security Communities
    {
        "id": "xz_aliyun",
        "name": "先知安全技术社区 (阿里云)",
        "category": "cn_sec",
        "feed_url": "https://xz.aliyun.com/feed",
        "site_url": "https://xz.aliyun.com/",
        "limit": 28,
    },
    {
        "id": "seebug",
        "name": "Seebug Paper (知道创宇)",
        "category": "cn_sec",
        "feed_url": "https://paper.seebug.org/rss/",
        "site_url": "https://paper.seebug.org/",
        "limit": 20,
    },
    # Data Breach & Privacy / Compliance Trackers
    {
        "id": "databreaches",
        "name": "DataBreaches.net",
        "category": "data_breach",
        "feed_url": "https://databreaches.net/feed/",
        "site_url": "https://databreaches.net/",
        "limit": 25,
    },
]


def fetch_single_rss(feed_cfg: dict[str, Any], kev_set: set[str]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    meta = {
        "id": feed_cfg["id"],
        "name": feed_cfg["name"],
        "category": feed_cfg["category"],
        "url": feed_cfg["site_url"],
    }
    try:
        raw = http_request(feed_cfg["feed_url"], timeout=REQUEST_TIMEOUT)
        items = parse_rss_or_atom(raw, feed_cfg, kev_set)
        return items, {**meta, "status": "ok", "count": len(items)}
    except Exception as exc:
        return [], {**meta, "status": "error", "error": str(exc), "count": 0}


def deduplicate_and_sort(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen_urls: set[str] = set()
    seen_titles: set[str] = set()
    unique: list[dict[str, Any]] = []

    for item in items:
        norm_url = (item.get("url") or "").strip().rstrip("/").lower()
        norm_title = re.sub(r"\W+", "", (item.get("title") or "").lower())[:80]
        if norm_url and norm_url in seen_urls and not norm_url.startswith("https://nvd.nist.gov/vuln/detail/"):
            continue
        if norm_title and norm_title in seen_titles:
            continue
        if norm_url:
            seen_urls.add(norm_url)
        if norm_title:
            seen_titles.add(norm_title)
        unique.append(item)

    unique.sort(key=lambda x: x.get("published_at", ""), reverse=True)
    return unique[:MAX_ITEMS_TOTAL]


def main() -> int:
    print("[SecPulse] Starting multi-source threat & vulnerability feed collection...")
    DATA_DIR.mkdir(parents=True, exist_ok=True)

    kev_items, kev_set, kev_meta = fetch_cisa_kev()
    print(f"  -> {kev_meta['name']}: {kev_meta['status']} ({kev_meta['count']} recent items, {len(kev_set)} total KEV CVEs)")

    all_items: list[dict[str, Any]] = list(kev_items)
    source_statuses: list[dict[str, Any]] = [kev_meta]

    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
        futures: list[concurrent.futures.Future[tuple[list[dict[str, Any]], dict[str, Any]]]] = [
            pool.submit(fetch_nvd_recent_cves, kev_set),
            pool.submit(fetch_github_advisories, kev_set),
            pool.submit(fetch_oscs_intelligence, kev_set),
            pool.submit(fetch_anquanke_api, kev_set),
            pool.submit(fetch_hibp_breaches),
            pool.submit(fetch_ransomware_live),
        ]
        for cfg in RSS_FEEDS:
            futures.append(pool.submit(fetch_single_rss, cfg, kev_set))

        for fut in concurrent.futures.as_completed(futures):
            items, meta = fut.result()
            all_items.extend(items)
            source_statuses.append(meta)
            status_icon = "OK" if meta["status"] == "ok" else f"WARN ({meta.get('error', '')[:60]})"
            print(f"  -> {meta['name']}: {status_icon} [{meta['count']} items]")

    merged = deduplicate_and_sort(all_items)
    for item in merged:
        enrich_item_geography(item)

    if len(merged) == 0 and OUTPUT_FILE.exists():
        print("[SecPulse] Warning: 0 items fetched (network unavailable?). Keeping existing feeds.json.")
        return 1

    now_utc = dt.datetime.now(dt.timezone.utc)
    cutoff_24h = (now_utc - dt.timedelta(hours=24)).isoformat()

    stats = {
        "total": len(merged),
        "critical": sum(1 for i in merged if i.get("severity") == "critical"),
        "high": sum(1 for i in merged if i.get("severity") == "high"),
        "kev": sum(1 for i in merged if i.get("kev") is True),
        "last_24h": sum(1 for i in merged if i.get("published_at", "") >= cutoff_24h),
        "by_category": {
            "vuln_db": sum(1 for i in merged if "vuln_db" in i.get("categories", [])),
            "intl_news": sum(1 for i in merged if "intl_news" in i.get("categories", [])),
            "cn_sec": sum(1 for i in merged if "cn_sec" in i.get("categories", [])),
            "data_breach": sum(1 for i in merged if "data_breach" in i.get("categories", [])),
        },
        "by_region": {
            "CN": sum(1 for i in merged if "CN" in i.get("regions", [])),
            "NA": sum(1 for i in merged if "NA" in i.get("regions", [])),
            "EU": sum(1 for i in merged if "EU" in i.get("regions", [])),
            "JP_KR": sum(1 for i in merged if "JP_KR" in i.get("regions", [])),
            "APAC": sum(1 for i in merged if "APAC" in i.get("regions", [])),
            "OTHER": sum(1 for i in merged if "OTHER" in i.get("regions", [])),
            "GLOBAL": sum(1 for i in merged if "GLOBAL" in i.get("regions", [])),
        },
        "sources_ok": sum(1 for s in source_statuses if s.get("status") == "ok"),
        "sources_total": len(source_statuses),
    }

    source_statuses.sort(key=lambda s: (s.get("category", ""), s.get("name", "")))

    output_payload = {
        "generated_at": now_utc.isoformat(),
        "stats": stats,
        "sources": source_statuses,
        "items": merged,
    }

    OUTPUT_FILE.write_text(
        json.dumps(output_payload, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    print(f"[SecPulse] Done! Saved {len(merged)} items across {stats['sources_ok']}/{stats['sources_total']} active sources -> {OUTPUT_FILE}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NOSTRA v1.00 — Deep Defensive Web Intelligence Platform
Developer: Hafed Mehdi Salah Eddine — FOX COMPANY — Algeria
Termux / Linux / Windows — Python 3.9+ — standard library only.

Defensive, authorized-only deep analysis:
  DNS + email security, public RDAP, TLS, HTTP security headers, cookies
  (names/flags only, values are never kept or shown), public path mapping
  (robots.txt / sitemap / homepage links), certificate-transparency
  subdomains, common-port exposure, technology fingerprints, WAF/CDN
  indicators, correlation of findings into defensive risk chains,
  probability estimates, evidence hashes, history diff, JSON/HTML reports.

Hard limits (by design, not options):
  No exploitation, no payloads, no brute force, no login bypass, no
  barrier/cookie bypass, no session or password values, no private data.
  A signed local authorization scope for the exact target is required.
"""
import argparse
import concurrent.futures
import hashlib
import hmac
import html
import ipaddress
import json
import os
import re
import secrets
import socket
import sqlite3
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone, timedelta
from html.parser import HTMLParser
from pathlib import Path

VERSION = "1.00"
DEVELOPER = "Hafed Mehdi Salah Eddine — FOX COMPANY"
UA = f"Nostra/{VERSION} (defensive authorized audit; FOX COMPANY)"
HOME = Path(os.environ.get("NOSTRA_HOME", str(Path.home() / ".nostra")))
TIMEOUT = 12
BODY_CAP = 2_000_000

C = {"r": "\033[91m", "g": "\033[92m", "y": "\033[93m", "b": "\033[94m",
     "c": "\033[96m", "m": "\033[95m", "w": "\033[97m", "d": "\033[90m",
     "bold": "\033[1m", "off": "\033[0m"}
if os.environ.get("NO_COLOR") or not sys.stdout.isatty():
    C = {k: "" for k in C}

BANNER = r"""
███╗   ██╗ ██████╗ ███████╗████████╗██████╗  █████╗
████╗  ██║██╔═══██╗██╔════╝╚══██╔══╝██╔══██╗██╔══██╗
██╔██╗ ██║██║   ██║███████╗   ██║   ██████╔╝███████║
██║╚██╗██║██║   ██║╚════██║   ██║   ██╔══██╗██╔══██║
██║ ╚████║╚██████╔╝███████║   ██║   ██║  ██║██║  ██║
╚═╝  ╚═══╝ ╚═════╝ ╚══════╝   ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝
   Deep Defensive Web Intelligence — authorized targets only
"""


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sha256_text(text):
    return hashlib.sha256(text.encode("utf-8", "ignore")).hexdigest()


# ---------------------------------------------------------------- scope ----
def _secret():
    HOME.mkdir(parents=True, exist_ok=True)
    p = HOME / ".nostra_secret"
    if not p.exists():
        p.write_text(secrets.token_hex(32))
        try:
            os.chmod(p, 0o600)
        except OSError:
            pass
    return p.read_text().strip().encode()


def normalize_target(raw):
    raw = (raw or "").strip()
    if not raw:
        raise ValueError("empty target")
    if "://" not in raw:
        raw = "https://" + raw
    u = urllib.parse.urlparse(raw)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ValueError("target must be an http(s) URL or domain")
    if u.username or u.password:
        raise ValueError("credentials in URL are refused")
    host = u.hostname.lower().rstrip(".")
    url = urllib.parse.urlunparse((u.scheme, u.netloc, u.path or "/", "", "", ""))
    return url, host


def registrable_domain(host):
    parts = host.split(".")
    if len(parts) <= 2 or all(p.isdigit() for p in parts):
        return host
    two_level = {"co.uk", "org.uk", "com.dz", "org.dz", "gov.dz", "co.jp",
                 "com.au", "com.br", "co.in", "com.tr", "com.eg", "com.sa"}
    if ".".join(parts[-2:]) in two_level and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def is_private_host(host):
    if host in ("localhost",) or host.endswith(".local") or host.endswith(".lan"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
    except ValueError:
        return False


def scope_path():
    HOME.mkdir(parents=True, exist_ok=True)
    return HOME / "scopes.json"


def load_scopes():
    p = scope_path()
    if not p.exists():
        return []
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return []


def create_scope(host, days=30):
    entry = {"host": host, "created": now_iso(),
             "expires": (datetime.now(timezone.utc) + timedelta(days=days)).isoformat(timespec="seconds"),
             "statement": "owner or written authorization for this exact target"}
    entry["sig"] = hmac.new(_secret(), json.dumps(
        {k: entry[k] for k in ("host", "created", "expires")},
        sort_keys=True).encode(), hashlib.sha256).hexdigest()
    scopes = [s for s in load_scopes() if s.get("host") != host]
    scopes.append(entry)
    scope_path().write_text(json.dumps(scopes, indent=2), encoding="utf-8")
    return entry


def valid_scope(host):
    for s in load_scopes():
        if s.get("host") != host:
            continue
        expect = hmac.new(_secret(), json.dumps(
            {k: s.get(k) for k in ("host", "created", "expires")},
            sort_keys=True).encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expect, s.get("sig", "")):
            return None
        try:
            if datetime.fromisoformat(s["expires"]) < datetime.now(timezone.utc):
                return None
        except (ValueError, KeyError):
            return None
        return s
    return None


# ----------------------------------------------------------------- http ----
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_opener = urllib.request.build_opener(_NoRedirect)


def fetch(url, method="GET", headers=None, cap=BODY_CAP, timeout=TIMEOUT, lab=False):
    """One request, no redirect following. Returns dict; never raises."""
    out = {"url": url, "status": None, "headers": {}, "set_cookie": [],
           "body": "", "error": None, "elapsed_ms": None}
    host = urllib.parse.urlparse(url).hostname or ""
    if is_private_host(host) and not lab:
        out["error"] = "private/local target refused (use --lab for your own lab)"
        return out
    req = urllib.request.Request(url, method=method, headers={
        "User-Agent": UA, "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
        **(headers or {})})
    t0 = time.time()
    try:
        with _opener.open(req, timeout=timeout) as resp:
            out["status"] = resp.status
            out["headers"] = {k.lower(): v for k, v in resp.headers.items()}
            out["set_cookie"] = resp.headers.get_all("Set-Cookie") or []
            raw = resp.read(cap) if method != "HEAD" else b""
            out["body"] = raw.decode("utf-8", "ignore")
    except urllib.error.HTTPError as e:
        out["status"] = e.code
        out["headers"] = {k.lower(): v for k, v in e.headers.items()}
        out["set_cookie"] = e.headers.get_all("Set-Cookie") or []
        try:
            out["body"] = e.read(cap).decode("utf-8", "ignore") if method != "HEAD" else ""
        except Exception:
            pass
    except Exception as e:  # DNS, TLS, timeout, reset...
        out["error"] = f"{type(e).__name__}: {e}"
    out["elapsed_ms"] = int((time.time() - t0) * 1000)
    return out


def fetch_chain(url, lab=False, max_hops=6):
    chain, current = [], url
    for _ in range(max_hops + 1):
        r = fetch(current, lab=lab)
        chain.append(r)
        loc = r["headers"].get("location")
        if r["status"] in (301, 302, 303, 307, 308) and loc:
            current = urllib.parse.urljoin(current, loc)
            continue
        break
    return chain


def fetch_json(url, timeout=TIMEOUT):
    r = fetch(url, headers={"Accept": "application/json"}, timeout=timeout)
    hops = 0
    while r["status"] in (301, 302, 303, 307, 308) and \
            r["headers"].get("location") and hops < 4:
        url = urllib.parse.urljoin(url, r["headers"]["location"])
        if urllib.parse.urlparse(url).scheme != "https":
            return None, "public API redirected to non-https"
        r = fetch(url, headers={"Accept": "application/json"}, timeout=timeout)
        hops += 1
    if r["error"] or not r["body"]:
        return None, r["error"] or f"HTTP {r['status']}"
    try:
        return json.loads(r["body"]), None
    except ValueError:
        return None, "invalid JSON from public source"


# -------------------------------------------------------------- findings ---
SEV_DEDUCT = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}
SEV_AR = {"critical": "حرجة", "high": "عالية", "medium": "متوسطة",
          "low": "منخفضة", "info": "معلومة"}


def finding(fid, title, severity, evidence, fix, confidence=95):
    return {"id": fid, "title": title, "severity": severity,
            "evidence": evidence, "fix": fix, "confidence": confidence}


# ------------------------------------------------------------------ dns ----
def doh(name, rtype):
    q = urllib.parse.urlencode({"name": name, "type": rtype})
    data, err = fetch_json(f"https://dns.google/resolve?{q}", timeout=10)
    if err or not data:
        return [], False, err
    answers = [a.get("data", "") for a in data.get("Answer", [])]
    return answers, bool(data.get("AD")), None


def engine_dns(host, domain):
    res = {"records": {}, "dnssec_ad": False, "spf": None, "dmarc": None,
           "caa": [], "errors": []}
    types = ["A", "AAAA", "MX", "NS", "TXT", "CAA"]
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        futs = {ex.submit(doh, domain, t): t for t in types}
        futs[ex.submit(doh, f"_dmarc.{domain}", "TXT")] = "DMARC"
        if host != domain:
            futs[ex.submit(doh, host, "CNAME")] = "CNAME(host)"
        for fut in concurrent.futures.as_completed(futs):
            t = futs[fut]
            try:
                answers, ad, err = fut.result()
            except Exception as e:
                answers, ad, err = [], False, str(e)
            if err:
                res["errors"].append(f"{t}: {err}")
            if t == "DMARC":
                res["dmarc"] = next((a.strip('"') for a in answers
                                     if "v=DMARC1" in a), None)
            else:
                res["records"][t] = answers
            res["dnssec_ad"] = res["dnssec_ad"] or ad
    for txt in res["records"].get("TXT", []):
        if "v=spf1" in txt:
            res["spf"] = txt.strip('"')
    res["caa"] = res["records"].get("CAA", [])
    # resolved IPs (system resolver, for port/TLS engines)
    ips = []
    try:
        for info in socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP):
            ip = info[4][0]
            if ip not in ips:
                ips.append(ip)
    except OSError as e:
        res["errors"].append(f"resolve: {e}")
    res["ips"] = ips
    return res


def dns_findings(dns, domain):
    f = []
    if not dns["records"].get("A") and not dns["records"].get("AAAA"):
        f.append(finding("DNS-NO-ADDR", "لا يوجد سجل عنوان A/AAAA للنطاق",
                         "high", f"{domain}: no A/AAAA in public DNS",
                         "تحقق من إعدادات DNS عند المسجّل والمستضيف."))
    mx = [m for m in dns["records"].get("MX", []) if not m.rstrip().endswith(" .")]
    if mx:
        if not dns["spf"]:
            f.append(finding("MAIL-NO-SPF", "بريد موجود دون سجل SPF",
                             "medium", "MX present, no v=spf1 TXT",
                             "أضف سجل SPF يحدد خوادم الإرسال المسموحة وينتهي بـ -all."))
        if not dns["dmarc"]:
            f.append(finding("MAIL-NO-DMARC", "لا توجد سياسة DMARC",
                             "medium", f"_dmarc.{domain}: no v=DMARC1",
                             "أضف DMARC تدريجياً: p=none للمراقبة ثم quarantine ثم reject."))
        elif "p=none" in dns["dmarc"]:
            f.append(finding("MAIL-DMARC-NONE", "DMARC في وضع المراقبة فقط (p=none)",
                             "low", dns["dmarc"],
                             "بعد مراجعة التقارير ارفع السياسة إلى quarantine ثم reject."))
        if dns["spf"] and ("+all" in dns["spf"] or "?all" in dns["spf"]):
            f.append(finding("MAIL-SPF-WEAK", "SPF ضعيف (+all/?all يسمح لأي مرسل)",
                             "high", dns["spf"], "استبدله بـ -all بعد حصر المرسلين الشرعيين."))
    if not dns["dnssec_ad"]:
        f.append(finding("DNS-NO-DNSSEC", "DNSSEC غير مفعّل أو غير مؤكد (AD flag غائب)",
                         "low", "DoH AD=false", "فعّل DNSSEC عند المسجّل إن دعمه.",
                         confidence=70))
    if not dns["caa"]:
        f.append(finding("DNS-NO-CAA", "لا يوجد سجل CAA لتقييد جهات إصدار الشهادات",
                         "low", "no CAA records",
                         "أضف CAA يسمح فقط بجهة الإصدار التي تستعملها فعلاً."))
    return f


# ----------------------------------------------------------------- rdap ----
def engine_rdap(domain):
    data, err = fetch_json(f"https://rdap.org/domain/{urllib.parse.quote(domain)}",
                           timeout=15)
    if err or not data:
        return {"error": err or "no RDAP data", "note":
                "بعض السجلات (مثل .dz) لا تنشر RDAP؛ الغياب لا يعني غياب المالك."}
    events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", [])}
    registrar, org = None, None
    for ent in data.get("entities", []):
        roles = ent.get("roles", [])
        vcard = ent.get("vcardArray", [None, []])[1] if ent.get("vcardArray") else []
        fn = next((v[3] for v in vcard if v and v[0] == "fn"), None)
        orgv = next((v[3] for v in vcard if v and v[0] == "org"), None)
        if "registrar" in roles:
            registrar = fn or orgv
        if "registrant" in roles:
            org = orgv or fn  # public fields only; redacted stays None
    return {"domain": data.get("ldhName"), "status": data.get("status", []),
            "registrar": registrar, "registrant_public_org": org,
            "registered": events.get("registration"),
            "expires": events.get("expiration"),
            "last_changed": events.get("last changed"),
            "nameservers": [n.get("ldhName") for n in data.get("nameservers", [])],
            "dnssec_signed": bool((data.get("secureDNS") or {}).get("delegationSigned"))}


def rdap_findings(rdap):
    f = []
    exp = rdap.get("expires")
    if exp:
        try:
            days = (datetime.fromisoformat(exp.replace("Z", "+00:00"))
                    - datetime.now(timezone.utc)).days
            rdap["days_to_expiry"] = days
            if days < 0:
                f.append(finding("DOMAIN-EXPIRED", "النطاق منتهي الصلاحية", "critical",
                                 f"expires={exp}", "جدّد فوراً قبل فقدان النطاق."))
            elif days <= 30:
                f.append(finding("DOMAIN-EXPIRING", f"النطاق ينتهي خلال {days} يوماً",
                                 "high", f"expires={exp}",
                                 "جدّد وفعّل التجديد التلقائي وقفل النقل."))
            elif days <= 90:
                f.append(finding("DOMAIN-EXPIRING-90", f"النطاق ينتهي خلال {days} يوماً",
                                 "medium", f"expires={exp}", "خطط للتجديد من الآن."))
        except ValueError:
            pass
    statuses = " ".join(rdap.get("status") or []).lower()
    if statuses and "transferprohibited" not in statuses.replace(" ", "") \
            and "clienttransferprohibited" not in statuses.replace(" ", ""):
        f.append(finding("DOMAIN-NO-LOCK", "لا يظهر قفل نقل النطاق (transfer lock)",
                         "low", f"status={rdap.get('status')}",
                         "فعّل قفل النقل عند المسجّل ضد النقل غير المصرّح.",
                         confidence=75))
    return f


# ------------------------------------------------------------------ tls ----
def engine_tls(host, port=443):
    res = {"host": host, "port": port}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                res["protocol"] = ss.version()
                cipher = ss.cipher()
                res["cipher"] = cipher[0] if cipher else None
                res["cipher_bits"] = cipher[2] if cipher else None
                cert = ss.getpeercert()
        res["subject"] = dict(x[0] for x in cert.get("subject", []))
        res["issuer"] = dict(x[0] for x in cert.get("issuer", []))
        res["san"] = [v for k, v in cert.get("subjectAltName", []) if k == "DNS"]
        res["not_before"] = cert.get("notBefore")
        res["not_after"] = cert.get("notAfter")
        try:
            exp = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z") \
                .replace(tzinfo=timezone.utc)
            res["days_to_expiry"] = (exp - datetime.now(timezone.utc)).days
        except (ValueError, KeyError):
            res["days_to_expiry"] = None
        res["verified"] = True
    except ssl.SSLCertVerificationError as e:
        res.update({"verified": False, "error": f"certificate verification failed: {e}"})
    except Exception as e:
        res.update({"verified": False, "error": f"{type(e).__name__}: {e}"})
    return res


def tls_findings(tls, scheme):
    f = []
    if scheme != "https":
        f.append(finding("HTTP-NO-TLS", "الهدف يُفتح عبر HTTP دون تشفير", "high",
                         "scheme=http", "فعّل HTTPS وحوّل كل HTTP إليه مع HSTS."))
        return f
    if tls.get("error") and not tls.get("verified"):
        if "verification" in tls["error"]:
            f.append(finding("TLS-ERROR", "فشل التحقق من شهادة TLS", "critical",
                             tls["error"],
                             "أصلح الشهادة والسلسلة واسم النطاق فوراً."))
        else:
            f.append(finding("TLS-UNVERIFIED",
                             "تعذّر التحقق المباشر من TLS (قد يكون بروكسي/شبكة الفحص)",
                             "medium", tls["error"],
                             "أعد الفحص من شبكة مباشرة (Termux) قبل الحكم على الشهادة.",
                             confidence=60))
        return f
    days = tls.get("days_to_expiry")
    if days is not None:
        if days < 0:
            f.append(finding("TLS-EXPIRED", "شهادة TLS منتهية", "critical",
                             f"notAfter={tls.get('not_after')}", "جدّد الشهادة فوراً."))
        elif days <= 14:
            f.append(finding("TLS-EXPIRING", f"شهادة TLS تنتهي خلال {days} يوماً",
                             "high", f"notAfter={tls.get('not_after')}",
                             "جدّد الآن وفعّل التجديد التلقائي والتنبيه."))
        elif days <= 30:
            f.append(finding("TLS-EXPIRING-30", f"شهادة TLS تنتهي خلال {days} يوماً",
                             "medium", f"notAfter={tls.get('not_after')}",
                             "تأكد من التجديد التلقائي."))
    if tls.get("protocol") in ("TLSv1", "TLSv1.1", "SSLv3"):
        f.append(finding("TLS-OLD", f"بروتوكول TLS قديم متفاوض عليه: {tls['protocol']}",
                         "high", tls["protocol"], "عطّل ما دون TLS 1.2."))
    return f


# ------------------------------------------------------- http / headers ----
SEC_HEADERS = {
    "strict-transport-security": ("HSTS", "high",
        "أضف Strict-Transport-Security: max-age=31536000; includeSubDomains"),
    "content-security-policy": ("CSP", "medium",
        "أضف Content-Security-Policy مقيدة بمصادر المحتوى الشرعية."),
    "x-content-type-options": ("X-Content-Type-Options", "low",
        "أضف X-Content-Type-Options: nosniff"),
    "x-frame-options": ("X-Frame-Options / frame-ancestors", "medium",
        "امنع التضمين بـ X-Frame-Options: SAMEORIGIN أو CSP frame-ancestors."),
    "referrer-policy": ("Referrer-Policy", "low",
        "أضف Referrer-Policy: strict-origin-when-cross-origin"),
    "permissions-policy": ("Permissions-Policy", "low",
        "أضف Permissions-Policy لتقييد الكاميرا/الميكروفون/الموقع."),
}


def parse_cookie_flags(set_cookie_headers):
    """Names and flags only. Values are discarded immediately, never stored."""
    cookies = []
    for raw in set_cookie_headers or []:
        parts = [p.strip() for p in raw.split(";")]
        if not parts or "=" not in parts[0]:
            continue
        name = parts[0].split("=", 1)[0].strip()
        attrs = {}
        for p in parts[1:]:
            if "=" in p:
                k, v = p.split("=", 1)
                attrs[k.strip().lower()] = v.strip()
            elif p:
                attrs[p.lower()] = True
        cookies.append({"name": name, "secure": "secure" in attrs,
                        "httponly": "httponly" in attrs,
                        "samesite": attrs.get("samesite"),
                        "path": attrs.get("path"), "domain": attrs.get("domain"),
                        "max_age": attrs.get("max-age")})
    return cookies


def header_findings(chain, final, scheme):
    f, h = [], final["headers"]
    if final["error"]:
        f.append(finding("HTTP-UNREACHABLE", "تعذر الوصول إلى الموقع", "high",
                         final["error"], "تحقق من الاستضافة وDNS والجدار الناري."))
        return f
    if scheme == "https" or final["url"].startswith("https"):
        for name, (label, sev, fix) in SEC_HEADERS.items():
            if name == "x-frame-options" and "frame-ancestors" in h.get(
                    "content-security-policy", ""):
                continue
            if name not in h:
                f.append(finding(f"HDR-{label.split()[0].upper()}",
                                 f"ترويسة حماية غائبة: {label}", sev,
                                 f"{name}: absent on {final['url']}", fix))
        hsts = h.get("strict-transport-security", "")
        m = re.search(r"max-age=(\d+)", hsts)
        if hsts and m and int(m.group(1)) < 15552000:
            f.append(finding("HDR-HSTS-SHORT", "HSTS بمدة قصيرة", "low",
                             hsts, "ارفع max-age إلى سنة على الأقل بعد التأكد."))
    csp = h.get("content-security-policy", "")
    if csp and ("'unsafe-inline'" in csp or "'unsafe-eval'" in csp):
        f.append(finding("HDR-CSP-UNSAFE", "CSP تسمح بـ unsafe-inline/eval", "medium",
                         csp[:220], "استبدلها بـ nonces/hashes وقلّل المصادر."))
    for leak in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
        if leak in h:
            f.append(finding(f"LEAK-{leak.upper()}", f"إفصاح تقني في الترويسة: {leak}",
                             "low", f"{leak}: {h[leak]}",
                             "أخفِ إصدارات الخادم/الإطار من الترويسات."))
    # http -> https upgrade behaviour
    if chain and chain[0]["url"].startswith("https://"):
        http_url = "http://" + chain[0]["url"][len("https://"):]
        probe = fetch(http_url, method="HEAD")
        loc = probe["headers"].get("location", "")
        if probe["status"] in (301, 302, 303, 307, 308) and loc.startswith("https://"):
            pass  # correct upgrade
        elif probe["status"] and probe["status"] < 400:
            f.append(finding("HTTP-NO-UPGRADE", "نسخة HTTP لا تُحوّل إلى HTTPS",
                             "high", f"GET {http_url} -> {probe['status']} location={loc or '-'}",
                             "حوّل كل HTTP إلى HTTPS بتحويل دائم 301."))
    return f


def cors_check(url, lab=False):
    probe_origin = "https://nostra-audit.invalid"
    r = fetch(url, method="GET", headers={"Origin": probe_origin}, lab=lab)
    acao = r["headers"].get("access-control-allow-origin")
    acac = r["headers"].get("access-control-allow-credentials")
    res = {"acao": acao, "acac": acac}
    f = []
    if acao == "*" and (acac or "").lower() == "true":
        f.append(finding("CORS-WILDCARD-CRED", "CORS: نجمة مع السماح بالاعتماديات",
                         "high", f"ACAO=* ACAC=true",
                         "قيّد CORS بنطاقات موثوقة محددة."))
    elif acao == probe_origin:
        sev = "high" if (acac or "").lower() == "true" else "medium"
        f.append(finding("CORS-REFLECT", "CORS يعكس أي Origin مرسل إليه", sev,
                         f"Origin {probe_origin} reflected, credentials={acac}",
                         "اعكس فقط قائمة نطاقات موثوقة صريحة."))
    elif acao == "*":
        f.append(finding("CORS-WILDCARD", "CORS مفتوح للجميع (*)", "low",
                         "ACAO=*", "إن كانت البيانات غير عامة، قيّد النطاقات."))
    return res, f


def cookie_findings(cookies, https):
    f = []
    for ck in cookies:
        issues = []
        if https and not ck["secure"]:
            issues.append("بدون Secure")
        if not ck["httponly"]:
            issues.append("بدون HttpOnly")
        if not ck["samesite"]:
            issues.append("بدون SameSite")
        if issues:
            sev = "medium" if (https and not ck["secure"]) or not ck["httponly"] else "low"
            f.append(finding("COOKIE-FLAGS",
                             f"كوكي «{ck['name']}» { ' و'.join(issues) }", sev,
                             f"name={ck['name']} secure={ck['secure']} "
                             f"httponly={ck['httponly']} samesite={ck['samesite']} "
                             f"(value never collected)",
                             "فعّل Secure + HttpOnly + SameSite=Lax/Strict لكوكيز الجلسة."))
    return f


# ----------------------------------------------------- html / path map -----
class PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links, self.scripts, self.forms, self.metas = [], [], [], []
        self._form = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "script" and a.get("src"):
            self.scripts.append({"src": a["src"], "sri": bool(a.get("integrity"))})
        elif tag == "link" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "meta":
            self.metas.append(a)
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "method": (a.get("method") or "get").lower(),
                          "inputs": []}
            self.forms.append(self._form)
        elif tag == "input" and self._form is not None:
            self._form["inputs"].append({"type": (a.get("type") or "text").lower(),
                                         "name": a.get("name", ""),
                                         "autocomplete": a.get("autocomplete")})

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None


SENSITIVE_PATH_WORDS = ("admin", "login", "wp-admin", "backup", "private",
                        "config", ".env", ".git", "phpmyadmin", "dashboard",
                        "internal", "staging", "dev", "test", "upload")


def parse_robots(text):
    disallow, allow, sitemaps = [], [], []
    for line in (text or "").splitlines():
        line = line.split("#", 1)[0].strip()
        if ":" not in line:
            continue
        k, v = [x.strip() for x in line.split(":", 1)]
        k = k.lower()
        if k == "disallow" and v:
            disallow.append(v)
        elif k == "allow" and v:
            allow.append(v)
        elif k == "sitemap" and v:
            sitemaps.append(v)
    return {"disallow": disallow, "allow": allow, "sitemaps": sitemaps}


def parse_sitemap(text, cap=300):
    urls = re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", text or "")
    return urls[:cap], len(urls)


def path_tree(paths):
    tree = {}
    for p in paths:
        seg = [s for s in urllib.parse.urlparse(p).path.split("/") if s]
        node = tree
        for s in seg[:3]:
            node = node.setdefault(s, {})
    return tree


def engine_paths(base_url, host, final, profile, lab=False):
    origin = urllib.parse.urlunparse(
        (urllib.parse.urlparse(base_url).scheme,
         urllib.parse.urlparse(base_url).netloc, "", "", "", ""))
    res = {"robots": None, "sitemap_urls": [], "sitemap_total": 0,
           "security_txt": None, "homepage_paths": [], "external_domains": [],
           "forms": [], "scripts": [], "tech": [], "sensitive_named_paths": []}
    robots_r = fetch(origin + "/robots.txt", lab=lab)
    sitemap_candidates = [origin + "/sitemap.xml"]
    if robots_r["status"] == 200 and "text" in robots_r["headers"].get("content-type", "text"):
        res["robots"] = parse_robots(robots_r["body"])
        sitemap_candidates = res["robots"]["sitemaps"][:3] or sitemap_candidates
    cap = 1000 if profile == "forensic" else 300
    for sm in sitemap_candidates[:3]:
        if urllib.parse.urlparse(sm).hostname not in (host, None) and \
                registrable_domain(urllib.parse.urlparse(sm).hostname or "") != registrable_domain(host):
            continue
        r = fetch(sm, lab=lab)
        if r["status"] == 200:
            urls, total = parse_sitemap(r["body"], cap=cap)
            # one level of sitemap-index expansion, same registrable domain only
            if urls and all(u.endswith(".xml") for u in urls[:5]) and profile != "quick":
                expanded = []
                for child in urls[:5]:
                    cr = fetch(child, lab=lab)
                    if cr["status"] == 200:
                        cu, _ = parse_sitemap(cr["body"], cap=cap)
                        expanded += cu
                if expanded:
                    urls, total = expanded[:cap], len(expanded)
            res["sitemap_urls"] = urls
            res["sitemap_total"] = total
            break
    for loc in ("/.well-known/security.txt", "/security.txt"):
        r = fetch(origin + loc, lab=lab)
        if r["status"] == 200 and ("contact" in r["body"].lower()):
            res["security_txt"] = {"url": origin + loc,
                                   "contact_lines": [ln.strip() for ln in r["body"].splitlines()
                                                     if ln.lower().startswith(("contact:", "expires:"))][:6]}
            break
    # homepage structure (already fetched as final)
    parser = PageParser()
    try:
        parser.feed(final["body"] or "")
    except Exception:
        pass
    same, external = set(), set()
    for href in parser.links:
        absu = urllib.parse.urljoin(final["url"], href)
        u = urllib.parse.urlparse(absu)
        if u.scheme not in ("http", "https"):
            continue
        if u.hostname == host:
            same.add(u.path or "/")
        elif u.hostname:
            external.add(u.hostname)
    res["homepage_paths"] = sorted(same)[:300]
    res["external_domains"] = sorted(external)[:100]
    res["forms"] = parser.forms[:20]
    res["scripts"] = parser.scripts[:60]
    all_paths = set(res["homepage_paths"]) | {
        urllib.parse.urlparse(u).path for u in res["sitemap_urls"]}
    if res["robots"]:
        all_paths |= set(res["robots"]["disallow"])
    res["path_tree"] = path_tree(sorted(all_paths))
    res["sensitive_named_paths"] = sorted(
        p for p in all_paths
        if any(w in p.lower() for w in SENSITIVE_PATH_WORDS))[:60]
    # technology fingerprints from public signals only
    body_l = (final["body"] or "").lower()
    h = final["headers"]
    tech = []
    signals = [
        ("WordPress", "wp-content" in body_l or "wp-includes" in body_l),
        ("Joomla", "joomla" in body_l), ("Drupal", "drupal" in body_l),
        ("Laravel", "laravel_session" in str(h) or "x-powered-by" in h and "php" in h.get("x-powered-by", "").lower()),
        ("PHP", ".php" in body_l or "php" in h.get("x-powered-by", "").lower()),
        ("ASP.NET", "asp.net" in h.get("x-powered-by", "").lower() or "__viewstate" in body_l),
        ("Next.js", "_next/static" in body_l), ("React", "react" in body_l),
        ("Vue.js", "vue" in body_l), ("Angular", "ng-version" in body_l),
        ("jQuery", "jquery" in body_l), ("Bootstrap", "bootstrap" in body_l),
        ("Cloudflare", "cloudflare" in h.get("server", "").lower() or "cf-ray" in h),
        ("Nginx", "nginx" in h.get("server", "").lower()),
        ("Apache", "apache" in h.get("server", "").lower()),
        ("LiteSpeed", "litespeed" in h.get("server", "").lower()),
        ("Google Analytics/GTM", "googletagmanager" in body_l or "google-analytics" in body_l),
    ]
    for name, hit in signals:
        if hit:
            tech.append(name)
    gen = next((m.get("content") for m in parser.metas
                if (m.get("name") or "").lower() == "generator"), None)
    if gen:
        tech.append(f"generator: {gen}")
    res["tech"] = tech
    res["_mixed_content"] = len(re.findall(r'(?:src|href)=["\']http://', final["body"] or ""))
    res["_scripts_no_sri"] = [s["src"] for s in parser.scripts
                              if not s["sri"] and
                              urllib.parse.urlparse(urllib.parse.urljoin(final["url"], s["src"])).hostname not in (host, None)]
    return res


def path_findings(paths, final):
    f = []
    if not paths["security_txt"]:
        f.append(finding("NO-SECURITY-TXT", "لا يوجد security.txt لبلاغات الثغرات",
                         "low", "/.well-known/security.txt absent",
                         "انشر security.txt بقناة اتصال أمنية واضحة وتاريخ انتهاء."))
    if paths["sensitive_named_paths"]:
        f.append(finding("PATH-SENSITIVE-NAMES",
                         "مسارات بأسماء حساسة ظاهرة في المصادر العامة (robots/sitemap/روابط)",
                         "medium",
                         ", ".join(paths["sensitive_named_paths"][:12]),
                         "لا تعتمد على إخفاء المسار: احمِها بمصادقة قوية وصلاحيات، "
                         "ولا تدرجها في sitemap.", confidence=85))
    if paths.get("_mixed_content"):
        f.append(finding("MIXED-CONTENT", "محتوى مختلط: موارد HTTP داخل صفحة HTTPS",
                         "medium", f"{paths['_mixed_content']} http:// resource(s)",
                         "حوّل كل الموارد إلى HTTPS."))
    if paths.get("_scripts_no_sri"):
        f.append(finding("SCRIPT-NO-SRI", "سكريبتات خارجية دون Subresource Integrity",
                         "low", ", ".join(paths["_scripts_no_sri"][:5]),
                         "أضف integrity + crossorigin أو استضف السكريبتات محلياً."))
    for form in paths["forms"]:
        types = [i["type"] for i in form["inputs"]]
        if "password" in types and form["method"] == "get":
            f.append(finding("FORM-PASSWORD-GET", "نموذج كلمة مرور يُرسل بـ GET",
                             "critical", f"action={form['action']} method=get",
                             "استعمل POST عبر HTTPS فقط، ولا تضع أسراراً في الرابط."))
        if "password" in types and str(form["action"]).startswith("http://"):
            f.append(finding("FORM-PASSWORD-HTTP", "نموذج كلمة مرور يرسل إلى HTTP",
                             "critical", f"action={form['action']}",
                             "أرسل الاعتماديات عبر HTTPS فقط."))
    return f


# ------------------------------------------- subdomains (public CT) ------
def engine_ct(domain):
    url = ("https://crt.sh/?q=" + urllib.parse.quote("%." + domain) + "&output=json")
    data, err = fetch_json(url, timeout=20)
    if err or not isinstance(data, list):
        return {"subdomains": [], "error": err or "no CT data"}
    subs = set()
    for row in data[:2000]:
        for name in str(row.get("name_value", "")).splitlines():
            name = name.strip().lower().lstrip("*.")
            if name.endswith(domain) and " " not in name:
                subs.add(name)
    return {"subdomains": sorted(subs)[:300], "total_seen": len(subs),
            "source": "crt.sh certificate transparency (public)"}


# ----------------------------------------------------------------- ports ---
COMMON_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
                80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
                465: "SMTPS", 587: "Submission", 993: "IMAPS", 995: "POP3S",
                1723: "PPTP", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
                5900: "VNC", 6379: "Redis", 8080: "HTTP-alt", 8443: "HTTPS-alt",
                9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB"}
RISKY_PORTS = {21: "high", 23: "critical", 3306: "high", 3389: "high",
               5432: "high", 5900: "high", 6379: "critical", 9200: "critical",
               11211: "high", 27017: "critical", 1723: "medium"}


def _port_open(host, port, timeout=2.5):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def engine_ports(host):
    open_ports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=24) as ex:
        futs = {ex.submit(_port_open, host, p): p for p in COMMON_PORTS}
        for fut in concurrent.futures.as_completed(futs):
            p = futs[fut]
            try:
                if fut.result():
                    open_ports.append(p)
            except Exception:
                pass
    return {"open": [{"port": p, "service_guess": COMMON_PORTS[p]}
                     for p in sorted(open_ports)],
            "checked": len(COMMON_PORTS),
            "note": "TCP connect only, no banner grabbing, no login attempts"}


def port_findings(ports):
    f = []
    for item in ports["open"]:
        p = item["port"]
        if p in RISKY_PORTS:
            f.append(finding(f"PORT-{p}",
                             f"منفذ حساس مفتوح للعموم: {p}/{item['service_guess']}",
                             RISKY_PORTS[p], f"tcp/{p} connect succeeded",
                             "أغلقه عن الإنترنت أو قيّده بـ VPN/قائمة سماح، "
                             "واشترط مصادقة قوية."))
    return f


def waf_indicators(headers):
    h = headers
    signs = []
    checks = [("Cloudflare", "cf-ray" in h or "cloudflare" in h.get("server", "").lower()),
              ("Akamai", "akamai" in str(h).lower()),
              ("Sucuri", "sucuri" in str(h).lower()),
              ("Imperva/Incapsula", "incap_ses" in str(h).lower() or "visid_incap" in str(h).lower()),
              ("AWS CloudFront/WAF", "cloudfront" in h.get("via", "").lower() or "x-amz-cf-id" in h),
              ("Fastly", "fastly" in h.get("via", "").lower() or "x-served-by" in h),
              ("ModSecurity (possible)", "mod_security" in str(h).lower())]
    for name, hit in checks:
        if hit:
            signs.append(name)
    return signs


# ----------------------------------------------------------- correlation ---
def correlate(findings, data):
    """Link findings into defensive risk chains with probability estimates.
    Probabilities are analyst estimates of exposure if left unpatched,
    labelled as estimates — never proof of compromise."""
    ids = {f["id"] for f in findings}
    chains = []

    def add(title, probability, steps, fix):
        chains.append({"title": title, "probability_estimate_pct": probability,
                       "steps": steps, "fix": fix,
                       "label": "تقدير دفاعي احتمالي، ليس إثبات اختراق"})

    if ("HDR-HSTS" in ids or "HTTP-NO-UPGRADE" in ids) and \
            any(f["id"] == "COOKIE-FLAGS" for f in findings):
        add("سلسلة تعرّض الجلسة عبر الشبكة", 65,
            ["غياب/ضعف HSTS أو تحويل HTTP", "كوكي جلسة دون Secure/HttpOnly",
             "احتمال اعتراض أو قراءة الجلسة على شبكة غير موثوقة"],
            "HSTS سنة + تحويل 301 + Secure/HttpOnly/SameSite لكل كوكي جلسة.")
    if "HDR-CSP" in ids and "SCRIPT-NO-SRI" in ids:
        add("سلسلة حقن محتوى عبر سكريبت خارجي", 50,
            ["لا CSP", "سكريبتات خارجية دون SRI",
             "أي اختراق لمزوّد السكريبت ينعكس مباشرة على الزوار"],
            "CSP مقيدة + SRI أو استضافة محلية للسكريبتات.")
    if "PATH-SENSITIVE-NAMES" in ids and "HDR-X-FRAME-OPTIONS" in ids:
        add("سطح إدارة مكشوف الاسم دون حماية تضمين", 40,
            ["مسارات إدارية ظاهرة في المصادر العامة", "لا منع تضمين (clickjacking)",
             "استهداف أسهل لصفحات الدخول والإدارة"],
            "مصادقة قوية + MFA للإدارة + X-Frame-Options/frame-ancestors.")
    if any(i.startswith("PORT-") for i in ids) and \
            ("MAIL-NO-DMARC" in ids or "MAIL-NO-SPF" in ids):
        add("بنية مكشوفة + هوية بريد قابلة للانتحال", 55,
            ["منافذ حساسة مفتوحة للعموم", "SPF/DMARC ناقص",
             "انتحال بريد النطاق + استهداف الخدمات المكشوفة في حملة واحدة"],
            "أغلق المنافذ الحساسة عن العموم وأكمل SPF/DKIM/DMARC إلى reject.")
    if data.get("ct", {}).get("total_seen", 0) >= 20 and "DNS-NO-CAA" in ids:
        add("سطح نطاقات فرعية واسع دون CAA", 35,
            [f"{data['ct']['total_seen']} نطاقاً فرعياً في سجلات الشهادات العامة",
             "لا سجل CAA", "سطح هجوم أوسع واحتمال نطاقات منسية"],
            "جرد النطاقات الفرعية، احذف المنسي، وأضف CAA.")
    if "TLS-EXPIRING" in ids or "DOMAIN-EXPIRING" in ids:
        add("خطر انقطاع قريب (شهادة/نطاق)", 80,
            ["انتهاء قريب لشهادة TLS أو النطاق", "دون تجديد مؤكد",
             "انقطاع الخدمة وثقة المتصفحات"],
            "جدّد الآن وفعّل التجديد التلقائي وتنبيهات قبل 30 يوماً.")
    return chains


def score_report(findings, engines_ok, engines_total):
    deduct = sum(SEV_DEDUCT[f["severity"]] for f in findings)
    score = max(0, 100 - deduct)
    grade = ("A" if score >= 90 else "B" if score >= 75 else
             "C" if score >= 60 else "D" if score >= 40 else "F")
    coverage = round(100 * engines_ok / engines_total) if engines_total else 0
    confidence = round(sum(f["confidence"] for f in findings) / len(findings)) \
        if findings else 90
    verified = round(100 * sum(1 for f in findings if f["confidence"] >= 90)
                     / len(findings)) if findings else 100
    return {"score": score, "grade": grade, "coverage_pct": coverage,
            "confidence_pct": confidence, "verification_pct": verified,
            "counts": {s: sum(1 for f in findings if f["severity"] == s)
                       for s in SEV_DEDUCT}}


# ---------------------------------------------------------------- history --
def db():
    HOME.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(HOME / "nostra.db")
    con.execute("CREATE TABLE IF NOT EXISTS scans (id TEXT PRIMARY KEY, ts TEXT,"
                " host TEXT, score INTEGER, grade TEXT, report TEXT)")
    return con


def save_history(report):
    con = db()
    con.execute("INSERT OR REPLACE INTO scans VALUES (?,?,?,?,?,?)",
                (report["scan_id"], report["timestamp"], report["host"],
                 report["metrics"]["score"], report["metrics"]["grade"],
                 json.dumps(report, ensure_ascii=False)))
    con.commit()
    con.close()


def previous_scan(host, exclude_id):
    con = db()
    row = con.execute("SELECT report FROM scans WHERE host=? AND id<>? "
                      "ORDER BY ts DESC LIMIT 1", (host, exclude_id)).fetchone()
    con.close()
    return json.loads(row[0]) if row else None


def diff_reports(old, new):
    if not old:
        return None
    old_ids = {f["id"] + f["title"] for f in old["findings"]}
    new_ids = {f["id"] + f["title"] for f in new["findings"]}
    return {"previous_scan": old["scan_id"], "previous_score": old["metrics"]["score"],
            "score_delta": new["metrics"]["score"] - old["metrics"]["score"],
            "new_findings": sorted(new_ids - old_ids),
            "resolved_findings": sorted(old_ids - new_ids)}


# ------------------------------------------------------------------- scan --
def run_scan(raw_target, profile="deep", authorized=False, lab=False,
             use_ports=True, use_ct=True, progress=None):
    url, host = normalize_target(raw_target)
    scheme = urllib.parse.urlparse(url).scheme
    domain = registrable_domain(host)
    if is_private_host(host) and not lab:
        raise PermissionError("هدف محلي/خاص مرفوض. استعمل --lab لمختبرك الخاص فقط.")
    if not valid_scope(host):
        if not authorized:
            raise PermissionError(
                f"لا يوجد نطاق تصريح موقّع لـ {host}. أنشئه بـ: "
                f"python3 nostra.py scope create {host}  "
                f"أو أعد التشغيل مع --authorized إن كنت المالك/المخوّل كتابياً.")
        create_scope(host)

    def step(name):
        if progress:
            progress(name)

    findings, engines_ok, engines_total = [], 0, 0
    data = {}

    step("DNS + أمن البريد")
    engines_total += 1
    data["dns"] = engine_dns(host, domain)
    if data["dns"]["records"].get("A") or data["dns"]["records"].get("AAAA") \
            or data["dns"]["ips"]:
        engines_ok += 1
    findings += dns_findings(data["dns"], domain)

    step("RDAP العام (المسجّل/الانتهاء)")
    engines_total += 1
    data["rdap"] = engine_rdap(domain)
    if not data["rdap"].get("error"):
        engines_ok += 1
    findings += rdap_findings(data["rdap"])

    step("TLS")
    engines_total += 1
    data["tls"] = engine_tls(host) if scheme == "https" else {"skipped": "http target"}
    if data["tls"].get("verified") or scheme != "https":
        engines_ok += 1
    findings += tls_findings(data["tls"], scheme)

    step("HTTP + الترويسات + الكوكيز")
    engines_total += 1
    chain = fetch_chain(url, lab=lab)
    final = chain[-1]
    if final["status"]:
        engines_ok += 1
    data["http"] = {
        "chain": [{"url": r["url"], "status": r["status"],
                   "location": r["headers"].get("location"),
                   "elapsed_ms": r["elapsed_ms"], "error": r["error"]}
                  for r in chain],
        "final_url": final["url"], "status": final["status"],
        "headers": final["headers"],
        "body_sha256": sha256_text(final["body"] or ""),
        "body_bytes": len((final["body"] or "").encode("utf-8", "ignore")),
        "waf_cdn_indicators": waf_indicators(final["headers"])}
    findings += header_findings(chain, final, scheme)
    cookies = parse_cookie_flags(
        [c for r in chain for c in r["set_cookie"]])
    data["cookies"] = cookies
    findings += cookie_findings(cookies, final["url"].startswith("https"))

    step("CORS")
    cors, cors_f = cors_check(final["url"], lab=lab)
    data["cors"] = cors
    findings += cors_f

    step("خريطة المسارات العامة + التقنيات")
    engines_total += 1
    paths = engine_paths(url, host, final, profile, lab=lab)
    engines_ok += 1
    findings += path_findings(paths, final)
    for k in ("_mixed_content", "_scripts_no_sri"):
        paths.pop(k, None)
    data["paths"] = paths

    if use_ct and profile != "quick":
        step("النطاقات الفرعية من سجلات الشهادات العامة")
        engines_total += 1
        data["ct"] = engine_ct(domain)
        if not data["ct"].get("error"):
            engines_ok += 1
    else:
        data["ct"] = {"skipped": profile}

    if use_ports and profile != "quick":
        step("المنافذ الشائعة (اتصال TCP فقط)")
        engines_total += 1
        data["ports"] = engine_ports(host)
        engines_ok += 1
        findings += port_findings(data["ports"])
    else:
        data["ports"] = {"skipped": profile}

    # dedupe findings, sort by severity
    seen, uniq = set(), []
    for f in findings:
        key = (f["id"], f["title"])
        if key not in seen:
            seen.add(key)
            uniq.append(f)
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    uniq.sort(key=lambda f: order[f["severity"]])

    report = {
        "tool": "NOSTRA", "version": VERSION, "developer": DEVELOPER,
        "scan_id": "NOS-" + hashlib.sha256(
            f"{host}{now_iso()}{secrets.token_hex(4)}".encode()).hexdigest()[:10].upper(),
        "timestamp": now_iso(), "target": url, "host": host, "domain": domain,
        "profile": profile,
        "scope": "signed local authorization scope for exact target",
        "limits": "defensive only: no exploitation, brute force, bypass, "
                  "or secret/session values",
        "metrics": score_report(uniq, engines_ok, engines_total),
        "findings": uniq, "data": data}
    report["chains"] = correlate(uniq, data)
    report["evidence_sha256"] = sha256_text(json.dumps(
        {"findings": uniq, "metrics": report["metrics"]},
        sort_keys=True, ensure_ascii=False))
    prev = previous_scan(host, report["scan_id"])
    report["diff_vs_previous"] = diff_reports(prev, report)
    save_history(report)
    return report


# ---------------------------------------------------------------- reports --
def render_text(r):
    m = r["metrics"]
    lines = [
        f"{C['c']}{C['bold']}NOSTRA v{VERSION}{C['off']} — {r['target']}",
        f"scan {r['scan_id']} · {r['timestamp']} · profile={r['profile']}",
        f"النتيجة {m['score']}/100 ({m['grade']}) · تغطية {m['coverage_pct']}% · "
        f"ثقة {m['confidence_pct']}% · تحقق {m['verification_pct']}%",
        f"حرجة {m['counts']['critical']} · عالية {m['counts']['high']} · "
        f"متوسطة {m['counts']['medium']} · منخفضة {m['counts']['low']}",
        ""]
    d = r["data"]
    lines.append(f"IP: {', '.join(d['dns'].get('ips', [])) or '-'} · "
                 f"تقنيات: {', '.join(d['paths'].get('tech', [])) or '-'} · "
                 f"WAF/CDN: {', '.join(d['http'].get('waf_cdn_indicators', [])) or 'غير مؤكد'}")
    if d.get("ct", {}).get("subdomains") is not None:
        lines.append(f"نطاقات فرعية عامة (CT): {d['ct'].get('total_seen', 0)}")
    if d.get("ports", {}).get("open") is not None:
        lines.append("منافذ مفتوحة: " + (", ".join(
            f"{p['port']}/{p['service_guess']}" for p in d["ports"]["open"]) or "لا شيء من القائمة"))
    lines.append(f"مسارات عامة مكتشفة: sitemap={d['paths'].get('sitemap_total', 0)} · "
                 f"رئيسية={len(d['paths'].get('homepage_paths', []))} · "
                 f"حساسة الاسم={len(d['paths'].get('sensitive_named_paths', []))}")
    lines.append("")
    for f in r["findings"]:
        col = {"critical": C["r"], "high": C["r"], "medium": C["y"],
               "low": C["b"], "info": C["d"]}[f["severity"]]
        lines.append(f"{col}[{SEV_AR[f['severity']]}]{C['off']} {f['title']} "
                     f"(ثقة {f['confidence']}%)")
        lines.append(f"   دليل: {f['evidence']}")
        lines.append(f"   إصلاح: {f['fix']}")
    if r["chains"]:
        lines.append("\nربط الظواهر — سلاسل خطر دفاعية (تقديرات احتمالية):")
        for ch in r["chains"]:
            lines.append(f" ⛓ {ch['title']} — احتمال تقديري {ch['probability_estimate_pct']}%")
            for s in ch["steps"]:
                lines.append(f"    → {s}")
            lines.append(f"    إصلاح السلسلة: {ch['fix']}")
    if r.get("diff_vs_previous"):
        df = r["diff_vs_previous"]
        lines.append(f"\nمقارنة بالفحص السابق {df['previous_scan']}: "
                     f"النتيجة {df['previous_score']} ← {m['score']} "
                     f"({df['score_delta']:+d}) · جديدة {len(df['new_findings'])} · "
                     f"أُصلحت {len(df['resolved_findings'])}")
    lines.append(f"\nبصمة الأدلة SHA-256: {r['evidence_sha256']}")
    lines.append("حدود Nostra: دفاعي مصرّح فقط — لا استغلال، لا تجاوز، لا قيم أسرار/جلسات.")
    return "\n".join(lines)


def render_html(r):
    m = r["metrics"]
    rows = "".join(
        f"<tr><td class='sev-{f['severity']}'>{SEV_AR[f['severity']]}</td>"
        f"<td>{html.escape(f['title'])}</td><td>{html.escape(f['evidence'])}</td>"
        f"<td>{html.escape(f['fix'])}</td><td>{f['confidence']}%</td></tr>"
        for f in r["findings"])
    chains = "".join(
        f"<li><b>{html.escape(c['title'])}</b> — احتمال تقديري "
        f"{c['probability_estimate_pct']}%<br>{' ← '.join(map(html.escape, c['steps']))}"
        f"<br>الإصلاح: {html.escape(c['fix'])}</li>" for c in r["chains"])
    return f"""<!DOCTYPE html><html lang="ar" dir="rtl"><head><meta charset="utf-8">
<title>NOSTRA — {html.escape(r['host'])}</title><style>
body{{font-family:system-ui,sans-serif;background:#0b1020;color:#e8ecf8;margin:24px}}
table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #2a3358;padding:8px;text-align:right}}
.sev-critical,.sev-high{{color:#ff6b6b}}.sev-medium{{color:#ffd166}}.sev-low{{color:#7cc7ff}}
.score{{font-size:42px;font-weight:800}}</style></head><body>
<h1>NOSTRA v{VERSION} — {html.escape(r['target'])}</h1>
<p>{r['scan_id']} · {r['timestamp']} · {html.escape(DEVELOPER)}</p>
<div class="score">{m['score']}/100 ({m['grade']})</div>
<p>تغطية {m['coverage_pct']}% · ثقة {m['confidence_pct']}% · تحقق {m['verification_pct']}%</p>
<table><tr><th>الخطورة</th><th>النتيجة</th><th>الدليل</th><th>الإصلاح</th><th>الثقة</th></tr>{rows}</table>
<h2>سلاسل الخطر (تقديرات دفاعية)</h2><ul>{chains or '<li>لا سلاسل مركبة</li>'}</ul>
<p>بصمة الأدلة SHA-256: {r['evidence_sha256']}</p>
<p>دفاعي مصرّح فقط: لا استغلال، لا تجاوز حواجز، لا قيم أسرار أو جلسات.</p>
</body></html>"""


def write_reports(r, outdir="."):
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    base = out / f"nostra-{r['host']}-{r['scan_id']}"
    jp, hp = str(base) + ".json", str(base) + ".html"
    Path(jp).write_text(json.dumps(r, ensure_ascii=False, indent=2), encoding="utf-8")
    Path(hp).write_text(render_html(r), encoding="utf-8")
    return jp, hp


# -------------------------------------------------------------------- cli --
def doctor():
    print(f"NOSTRA v{VERSION} — {DEVELOPER}")
    print(f"Python {sys.version.split()[0]} · home={HOME} · stdlib only: OK")
    for name, url in (("DoH", "https://dns.google/resolve?name=example.com&type=A"),
                      ("RDAP", "https://rdap.org/domain/example.com"),
                      ("CT", "https://crt.sh/?q=example.com&output=json")):
        _, err = fetch_json(url, timeout=10)
        print(f"  {name}: {'OK' if not err else 'unavailable (' + str(err) + ')'}")
    print("المحركات: DNS/بريد · RDAP · TLS · HTTP/ترويسات/كوكيز · CORS · "
          "مسارات عامة · CT · منافذ · ربط سلاسل · تقارير JSON/HTML · تاريخ ومقارنة")


def menu():
    print(C["c"] + BANNER + C["off"])
    print(f"المطور: {DEVELOPER} · v{VERSION}")
    print("دفاعي مصرّح فقط: لا استغلال، لا تجاوز، لا قيم أسرار/جلسات.\n")
    while True:
        print("1) فحص عميق كامل   2) فحص سريع   3) فحص جنائي موسّع")
        print("4) إنشاء نطاق تصريح   5) التاريخ   6) Doctor   0) خروج")
        choice = input("nostra> ").strip()
        if choice == "0":
            return
        if choice in ("1", "2", "3"):
            target = input("الرابط/النطاق (موقعك أو مصرّح لك كتابياً): ").strip()
            confirm = input("تأكيد: أنت المالك أو مخوّل كتابياً؟ اكتب نعم: ").strip()
            if confirm not in ("نعم", "yes", "YES"):
                print("أُلغي: التصريح شرط أساسي.")
                continue
            profile = {"1": "deep", "2": "quick", "3": "forensic"}[choice]
            try:
                r = run_scan(target, profile=profile, authorized=True,
                             progress=lambda n: print(f"  … {n}"))
                print(render_text(r))
                jp, hp = write_reports(r)
                print(f"\nالتقارير: {jp} · {hp}")
            except (PermissionError, ValueError) as e:
                print(f"[✖] {e}")
        elif choice == "4":
            target = input("النطاق: ").strip()
            try:
                _, host = normalize_target(target)
                s = create_scope(host)
                print(f"أُنشئ نطاق تصريح موقّع لـ {host} حتى {s['expires']}")
            except ValueError as e:
                print(f"[✖] {e}")
        elif choice == "5":
            con = db()
            for row in con.execute("SELECT ts,host,score,grade,id FROM scans "
                                   "ORDER BY ts DESC LIMIT 20"):
                print(" · ".join(str(x) for x in row))
            con.close()
        elif choice == "6":
            doctor()
        print()


def main(argv=None):
    ap = argparse.ArgumentParser(prog="nostra", description=__doc__)
    sub = ap.add_subparsers(dest="cmd")
    for name in ("go", "scan", "check"):
        p = sub.add_parser(name, help="deep defensive scan of an authorized target")
        p.add_argument("target")
        p.add_argument("--profile", choices=("quick", "deep", "forensic"),
                       default="deep" if name != "check" else "quick")
        p.add_argument("--authorized", action="store_true",
                       help="I own this target or hold written authorization")
        p.add_argument("--lab", action="store_true",
                       help="allow private/local target (your own lab only)")
        p.add_argument("--no-ports", action="store_true")
        p.add_argument("--no-ct", action="store_true")
        p.add_argument("--json", action="store_true", help="print JSON only")
        p.add_argument("--out", default=".", help="report output directory")
    ps = sub.add_parser("scope", help="signed authorization scopes")
    ps.add_argument("action", choices=("create", "list"))
    ps.add_argument("target", nargs="?")
    sub.add_parser("history")
    sub.add_parser("doctor")
    ap.add_argument("--version", action="store_true")
    args = ap.parse_args(argv)

    if args.version:
        print(f"NOSTRA v{VERSION} — {DEVELOPER}")
        return 0
    if not args.cmd:
        menu()
        return 0
    if args.cmd == "doctor":
        doctor()
        return 0
    if args.cmd == "history":
        con = db()
        for row in con.execute("SELECT ts,host,score,grade,id FROM scans "
                               "ORDER BY ts DESC LIMIT 30"):
            print(" · ".join(str(x) for x in row))
        con.close()
        return 0
    if args.cmd == "scope":
        if args.action == "list":
            for s in load_scopes():
                print(f"{s['host']} · حتى {s['expires']} · "
                      f"{'صالح' if valid_scope(s['host']) else 'منتهي/غير صالح'}")
            return 0
        if not args.target:
            print("scope create <domain>", file=sys.stderr)
            return 2
        _, host = normalize_target(args.target)
        s = create_scope(host)
        print(f"نطاق تصريح موقّع لـ {host} حتى {s['expires']}")
        return 0
    # scan commands
    try:
        r = run_scan(args.target, profile=args.profile,
                     authorized=args.authorized, lab=args.lab,
                     use_ports=not args.no_ports, use_ct=not args.no_ct,
                     progress=None if args.json else
                     (lambda n: print(f"  … {n}", flush=True)))
    except (PermissionError, ValueError) as e:
        print(f"[✖] {e}", file=sys.stderr)
        return 2
    jp, hp = write_reports(r, args.out)
    if args.json:
        print(json.dumps(r, ensure_ascii=False, indent=2))
    else:
        print(render_text(r))
        print(f"\nالتقارير: {jp} · {hp}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

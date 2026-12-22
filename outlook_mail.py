#!/usr/bin/env python3

import argparse
import json
import os
import re
import sys
import html as html_lib
from datetime import datetime, timezone
from pathlib import Path
import msal
import requests
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

BASE_DIR = Path(__file__).resolve().parent
CONFIG_FILE = BASE_DIR / "config.json"
CACHE_FILE = BASE_DIR / "token_cache.bin"
BLOCKLIST_FILE = BASE_DIR / "blocked_domains.txt"
FAKEWIN_LOG_FILE = BASE_DIR / "fakewin_scan_log.jsonl"
SPAM_SENDER_LOG_FILE = BASE_DIR / "spam_sender_log.jsonl"
BLOCKLIST_CANDIDATES_FILE = BASE_DIR / "blocklist_candidates.txt"
STATS_FILE = BASE_DIR / "stats.json"
DEFAULT_OLLAMA_URL = "http://127.0.0.1:8082/v1/chat/completions"
DEFAULT_OLLAMA_MODEL = "muse-glimmer-1.5-uncensored"
GRAPH_BASE = "https://graph.microsoft.com/v1.0"
SCOPES = ["Mail.ReadWrite"]

# --- KONFIGURATION & UTILITIES ---

def load_config():
    if not CONFIG_FILE.exists():
        raise SystemExit(f"Fehlt: {CONFIG_FILE}")
    with CONFIG_FILE.open("r", encoding="utf-8") as f:
        return json.load(f)

def load_cache():
    cache = msal.SerializableTokenCache()
    if CACHE_FILE.exists():
        cache.deserialize(CACHE_FILE.read_text(encoding="utf-8"))
    return cache

def save_cache(cache):
    if cache.has_state_changed:
        CACHE_FILE.write_text(cache.serialize(), encoding="utf-8")
        CACHE_FILE.chmod(0o600)

def get_token():
    config = load_config()
    authority = f"https://login.microsoftonline.com/{config.get('tenant', 'common')}"
    app = msal.PublicClientApplication(
        client_id=config["client_id"],
        authority=authority,
        token_cache=load_cache(),
    )
    accounts = app.get_accounts()
    result = None
    if accounts:
        result = app.acquire_token_silent(SCOPES, account=accounts[0])
    if not result:
        flow = app.initiate_device_flow(scopes=SCOPES)
        if "user_code" not in flow:
            raise SystemExit(f"Device-Code-Flow fehlgeschlagen: {flow}")
        print(flow["message"])
        sys.stdout.flush()
        result = app.acquire_token_by_device_flow(flow)
    save_cache(app.token_cache)
    if "access_token" not in result:
        raise SystemExit(f"Token-Fehler: {json.dumps(result, indent=2, ensure_ascii=False)}")
    return result["access_token"]

# --- GRAPH API ---

def graph_get(path, params=None):
    token = get_token()
    r = requests.get(
        GRAPH_BASE + path,
        headers={"Authorization": f"Bearer {token}"},
        params=params or {},
        timeout=30,
    )
    if not r.ok:
        raise SystemExit(f"Graph GET Fehler {r.status_code}: {r.text}")
    return r.json()

def graph_delete(path):
    token = get_token()
    r = requests.delete(
        GRAPH_BASE + path,
        headers={"Authorization": f"Bearer {token}"},
        timeout=30,
    )
    if r.status_code != 204:
        raise SystemExit(f"Graph DELETE Fehler {r.status_code}: {r.text}")

def graph_post(path, payload=None):
    token = get_token()
    r = requests.post(
        GRAPH_BASE + path,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
        json=payload or {},
        timeout=30,
    )
    if not r.ok:
        raise SystemExit(f"Graph POST Fehler {r.status_code}: {r.text}")
    if not r.text.strip():
        return {}
    return r.json()

def graph_move_to_deleted(message_id):
    return graph_post(f"/me/messages/{message_id}/move", {"destinationId": "deleteditems"})

# --- DOMAIN & STATS ---

def normalize_domain(domain):
    domain = domain.strip().lower()
    domain = re.sub(r"^https?://", "", domain)
    domain = domain.rstrip("/")
    domain = re.sub(r"^www\.", "", domain)
    domain = domain.strip()
    if not re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", domain):
        raise SystemExit(f"Ungültige Domain: {domain}")
    return domain

def sender_address(message):
    for field in ("from", "sender"):
        item = message.get(field)
        if item and item.get("emailAddress"):
            address = item["emailAddress"].get("address")
            if address:
                return address.lower()
    return ""

def sender_domain(message):
    address = sender_address(message)
    if "@" not in address:
        return ""
    return address.rsplit("@", 1)[1].lower()

def load_blocklist():
    if not BLOCKLIST_FILE.exists():
        return set()
    domains = set()
    for line in BLOCKLIST_FILE.read_text(encoding="utf-8").splitlines():
        line = line.strip().lower()
        if not line or line.startswith("#"):
            continue
        try:
            domains.add(normalize_domain(line))
        except SystemExit:
            pass # Ignoriere ungültige Einträge in der Liste
    return domains

def domain_matches(domain, blocked_domains):
    if not domain:
        return False
    for blocked in blocked_domains:
        if domain == blocked or domain.endswith("." + blocked):
            return True
    return False

def load_stats():
    if not STATS_FILE.exists():
        return {
            "blocklist_deleted": 0,
            "ai_moved_to_trash": 0,
            "total_handled": 0,
            "runs": 0,
            "last_run": None,
        }
    try:
        with STATS_FILE.open("r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        data = {}
    data.setdefault("blocklist_deleted", 0)
    data.setdefault("ai_moved_to_trash", 0)
    data.setdefault("total_handled", 0)
    data.setdefault("runs", 0)
    data.setdefault("last_run", None)
    return data

def save_stats(stats):
    STATS_FILE.write_text(json.dumps(stats, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    STATS_FILE.chmod(0o600)

def update_stats(blocklist_deleted=0, ai_moved_to_trash=0):
    stats = load_stats()
    stats["blocklist_deleted"] += int(blocklist_deleted)
    stats["ai_moved_to_trash"] += int(ai_moved_to_trash)
    stats["total_handled"] = stats["blocklist_deleted"] + stats["ai_moved_to_trash"]
    stats["runs"] += 1
    stats["last_run"] = datetime.now(timezone.utc).isoformat()
    save_stats(stats)
    push_stats_to_ha(stats)


def push_stats_to_ha(stats):
    """Schreibt den Zaehler in einen persistenten HA-Helfer (input_number).

    HA speichert input_number-Werte ueber Neustarts (restore_state); der
    Template-Sensor sensor.odin_mail_spam_counter liest den Helfer. Dadurch
    bleibt der Wert sichtbar, auch wenn Odin aus ist.
    """
    try:
        cfg = load_config()
    except SystemExit:
        cfg = {}
    url = (os.environ.get("OUTLOOK_MAIL_HA_URL") or cfg.get("ha_url") or "").rstrip("/")
    token = os.environ.get("OUTLOOK_MAIL_HA_TOKEN") or cfg.get("ha_token") or ""
    helper = (
        os.environ.get("OUTLOOK_MAIL_HA_HELPER")
        or cfg.get("ha_helper_entity")
        or "input_number.odin_mail_spam_counter_raw"
    )
    if not url or not token:
        return False
    try:
        r = requests.post(
            f"{url}/api/services/input_number/set_value",
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            json={"entity_id": helper, "value": int(stats.get("total_handled", 0))},
            timeout=10,
        )
        r.raise_for_status()
        return True
    except requests.RequestException as exc:
        print(f"WARNUNG: HA-Push fehlgeschlagen ({url}): {exc}")
        return False


def show_stats(json_output=False):
    stats = load_stats()
    if json_output:
        print(json.dumps(stats, ensure_ascii=False, indent=2))
        return
    print("Blacklist gelöscht:", stats["blocklist_deleted"])
    print("KI in Papierkorb verschoben:", stats["ai_moved_to_trash"])
    print("Gesamt verarbeitet:", stats["total_handled"])
    print("Läufe:", stats["runs"])
    print("Letzter Lauf:", stats["last_run"])

# --- TEXT & LLM PROCESSING ---

def clean_html_text(value):
    value = value or ""
    value = html_lib.unescape(value)
    value = re.sub(r"(?is)<(script|style).*?>.*?</\1>", " ", value)
    value = re.sub(r"(?s)<[^>]+>", " ", value)
    value = re.sub(r"\s+", " ", value).strip()
    return value

def extract_json_object(text):

    text = text or ""

    text = re.sub(r"```(?:json)?\\s*", "", text, flags=re.I)

    text = text.replace("```", "").strip()



    decoder = json.JSONDecoder()

    for i, char in enumerate(text):

        if char != "{":

            continue

        try:

            obj, _ = decoder.raw_decode(text[i:])

            if isinstance(obj, dict):

                return obj

        except json.JSONDecodeError:

            continue



    raise ValueError("Keine gültige JSON-Antwort gefunden")



def llama_cpp_available():
    url=os.environ.get("OUTLOOK_MAIL_OLLAMA_URL",DEFAULT_OLLAMA_URL)
    base=url.split("/v1/",1)[0].rstrip("/")
    try:
        r=requests.get(base+"/v1/models",timeout=5)
        return r.ok
    except requests.exceptions.RequestException:
        return False

def ollama_generate(prompt, model=None):
    url = os.environ.get("OUTLOOK_MAIL_OLLAMA_URL", DEFAULT_OLLAMA_URL)
    # Explizit gesetztes Modell hat Vorrang (--model oder Env-Var).
    explicit_model = model or os.environ.get("OUTLOOK_MAIL_OLLAMA_MODEL") or None

    # Überprüfung der LLM-Verfügbarkeit (Guard Clause)
    try:
        base = url.split("/v1/", 1)[0].rstrip("/")
        r = requests.get(base + "/v1/models", timeout=5)
        if not r.ok:
            raise ConnectionError(f"LLM-Service unter {url} nicht erreichbar (HTTP {r.status_code}). LLM-Analyse übersprungen.")
    except requests.exceptions.RequestException:
        raise ConnectionError(f"Konnte LLM-Service unter {url} nicht erreichen. LLM-Analyse übersprungen.")

    # Ohne explizites Modell: das (erste) geladene Modell vom Server
    # übernehmen. Die OpenAI-kompatible API akzeptiert auch ein
    # fehlendes model-Feld (nimmt dann das einzige Modell), die
    # Abfrage hier macht den Job aber nach einem Modellwechsel
    # ohne Skript-Aenderung lauffaehig.
    if explicit_model:
        model = explicit_model
    else:
        try:
            ids = [m.get("id") for m in r.json().get("data", []) if m.get("id")]
            model = ids[0] if ids else DEFAULT_OLLAMA_MODEL
        except Exception:
            model = DEFAULT_OLLAMA_MODEL

    # NInfer im OpenAI-Chat-API-Modus (/v1/chat/completions)
    payload = {
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "stream": False,
        "temperature": 0.0,
        "max_tokens": 1024,
    }
    headers = {"Authorization": "Bearer " + os.environ.get("OUTLOOK_MAIL_API_KEY", "local-dummy")}
    r = requests.post(url, json=payload, headers=headers, timeout=120)
    if not r.ok:
        raise SystemExit(f"llama.cpp Fehler {r.status_code}: {r.text}")
    data = r.json()
    # OpenAI-Format: Antwort steht in choices[0].text
    return data.get("choices", [{}])[0].get("message", {}).get("content", "")

def deterministic_spam_override(message, reason=""):
    subject = message.get("subject", "") or ""
    preview = message.get("bodyPreview", "") or ""
    body_obj = message.get("body") or {}
    body = clean_html_text(body_obj.get("content", ""))
    full = f"{subject} {preview} {body} {reason}".lower().replace("ß", "ss")

    dating_terms = [
        "diskrete treffen", "heisse treffen", "heiße treffen", "offenes weib", 
        "gute massage", "good massage", "come to my place", "dating-spam", 
        "flirt-spam", "erotik-spam", "fake-dating", "single frauen", 
        "frauen aus deiner naehe", "frauen aus deiner nähe", "kontakte aus der naehe", 
        "kontakte aus der nähe", "seitensprung", "affaere", "affäre", 
        "hookup", "sexuelle", "nackte", "milf", "chat-einladung", "chat einladung", 
        "diskret treffen",
    ]
    for term in dating_terms:
        if term in full:
            return {"hit": True, "category": "dating_erotik_spam", "confidence": 0.98, "reason": f"Dating-/Erotik-Spam erkannt: {term}"}

    phishing_terms = [
        "keep your email active", "email active", "mail active", "konto aktiv", 
        "konto aktivieren", "konto deaktiviert", "konto gesperrt", "account blocked", 
        "blocked your account", "account will be deleted", "photos and videos will be deleted", 
        "take action", "bestätigung erforderlich", "bestaetigung erforderlich", 
        "securego", "tan-app", "tan app", "wichtige sicherheitsmitteilung", 
        "sicherheitsmitteilung zu ihrem konto", "mitteilung zu ihrem onlinebereich", 
        "statusaktualisierung zu ihrem vorgang", "vorgang #", "verify your account", 
        "confirm your account", "confirm your email", "password expires", "mailbox quota", 
        "storage limit", "onlinebereich", "kundenkonto",
    ]
    for term in phishing_terms:
        if term in full:
            return {"hit": True, "category": "phishing_fake_kontoaktion", "confidence": 0.95, "reason": f"Phishing/Fake-Kontoaktion erkannt: {term}"}

    donation_terms = [
        "spendenaufruf", "spende jetzt", "jetzt spenden", "bitte spenden", 
        "jede spende hilft", "jede stunde zählt", "jede stunde zaehlt", 
        "in venezuela zählt jetzt jede stunde", "in venezuela zaehlt jetzt jede stunde", 
        "humanitäre hilfe", "humanitaere hilfe", "nothilfe", "not leidende", 
        "kinder in not", "retten sie leben", "ihre hilfe wird gebraucht", 
        "unterstützen sie jetzt", "unterstuetzen sie jetzt", "helfen sie jetzt", 
        "dringender spendenaufruf", "charity", "donation", "donate now", "urgent appeal",
    ]
    for term in donation_terms:
        if term in full:
            return {"hit": True, "category": "spendenaufruf_spam", "confidence": 0.90, "reason": f"Spendenaufruf im Junk-Ordner erkannt: {term}"}

    suspicious_domains = [
        "cbgcladiesacademy.co.uk",
        "norgekontroll.com",
        "ecomsend.net",
    ]
    domain = sender_domain(message)
    if domain in suspicious_domains:
        return {"hit": True, "category": "suspicious_domain", "confidence": 0.90, "reason": f"Verdächtige Absenderdomain im Junk-Ordner: {domain}"}
    gambling_terms = ["glücksspiel", "freispiele", "einzahlungsbonus", "einzahlungsbonus", "casino", "jackpot", "bonus spins", "bonus", "freispiele"]

    gambling_hits = sum(1 for term in gambling_terms if term in full)

    if gambling_hits >= 2:

        return {"hit": True, "category": "gluecksspiel_spam", "confidence": 0.99, "reason": "Glücksspiel-/Bonuswerbung im Junk-Ordner erkannt."}



    # Gutschein-Köder-Werbung (z. B. Black-Week-Verteiler mit Amazon-Gutschein-Versprechen)
    coupon_bait_terms = ["amazon-gutschein", "amazon gutschein"]
    if any(x in full for x in coupon_bait_terms):
        term = next(x for x in coupon_bait_terms if x in full)
        return {"hit": True, "category": "gutschein_koeder_spam", "confidence": 0.97, "reason": f"Gutschein-Köder-Werbung erkannt: {term}"}

    # Umfrage-/Feedback-Werbung mit Gewinn-, Prämien- oder Lockangebot
    commercial_lock = ["umfrage", "feedback", "survey"]
    commercial_trigger = ["gewinnen", "gewinn", "sichern", "praemie", "preis", "geschenk", "gutschein"]
    if any(x in full for x in commercial_lock) and any(x in full for x in commercial_trigger):
        return {"hit": True, "category": "werbung_gewinnspiel", "confidence": 0.97, "reason": "Umfrage-/Feedback-Werbung mit Gewinn-, Prämien- oder Lockangebot erkannt."}

    # Extreme Bonus-/Gewinnwerbung mit Geldbetrag
    winner_terms = ["winners", "winner", "gewinner", "gewinnern"]
    money_pattern = re.search(r"(?:[$€£]\s?\d{2,3}(?:[,.]\d{3})*(?:[,.]\d{2})?|\d{2,3}(?:[,.]\d{3})+\s?(?:€|eur|usd|dollar|dollars))", full)
    if "welcome bonus" in full and money_pattern:
        return {"hit": True, "category": "bonus_gewinnspam", "confidence": 0.995, "reason": "Unaufgeforderte Bonuswerbung mit hohem Geldbetrag erkannt."}
    if any(x in full for x in winner_terms) and any(x in full for x in ["bonus", "jackpot", "prize", "gewinn"]) and money_pattern:
        return {"hit": True, "category": "bonus_gewinnspam", "confidence": 0.995, "reason": "Unaufgeforderte Gewinnwerbung mit Geldbetrag erkannt."}
    return None



def classify_fakewin(message, model=None):

    subject = message.get("subject", "") or ""

    sender = sender_address(message)

    domain = sender_domain(message)

    preview = message.get("bodyPreview", "") or ""

    body_obj = message.get("body") or {}

    body = clean_html_text(body_obj.get("content", ""))

    mail_text = (body or preview)[:3000]



    prompt = "/no_think\nKlassifiziere die folgende E-Mail als SPAM oder OK.\n\nWichtig: Diese Mail wurde bereits von Outlook als Junk markiert. Unerlaubte Massenwerbung gilt als SPAM - dazu zaehlen Rabatt- und Verkaufsaktionen, Knappheits-Claims (z. B. 'nur 100 Kunden', 'limitierte Aktion', 'nur bis ...'), Gutschein- und Bonuskoeder, Produktmarketing und Werbe-Newsletter, die nicht eindeutig abonniert wurden. Nur echte persoenliche Korrespondenz oder nachweislich individuell adressierte Nachrichten sind OK.\n\nAntworte am Ende mit exakt einer Zeile:\nKLASSIFIKATION: SPAM\noder\nKLASSIFIKATION: OK\n\nE-Mail:\nVon: " + sender + "\nDomain: " + domain + "\nBetreff: " + subject + "\nText: " + mail_text + "\n\nKLASSIFIKATION:"



    try:

        raw = ollama_generate(prompt, model=model)

        cleaned = raw.replace("<think>", "").replace("</think>", "").strip().upper()

        # Homoglyphen-Normalisierung: kyrillische/griechische Lookalikes zu ASCII
        import unicodedata
        cleaned = unicodedata.normalize("NFKC", cleaned)
        _HOMOGLYPHS = {
            "\u041a": "K", "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041d": "H", "\u041e": "O", "\u0420": "P",
            "\u0421": "C", "\u0422": "T", "\u0425": "X", "\u041c": "M", "\u0406": "I", "\u0505": "S", "\u0408": "J",
            "\u042e": "Y", "\u043e": "O", "\u0435": "E", "\u0430": "A", "\u0440": "P", "\u0441": "C", "\u0445": "X",
            "\u0456": "I", "\u0455": "S", "\u0443": "Y", "\u03ba": "K", "\u03bd": "V", "\u03b7": "N", "\u039f": "O",
            "\u0395": "E", "\u0391": "A", "\u0399": "I", "\u03a5": "Y", "\u039d": "N", "\u039a": "K", "\u03a1": "P",
            "\u03a4": "T", "\u039c": "M", "\u03a7": "X", "\u0392": "B", "\u10d0": "A",
        }
        cleaned = cleaned.translate(str.maketrans(_HOMOGLYPHS))



        # Tolerantes Matching: auch Schreibvarianten wie "KLASSIFIZIERUNG" akzeptieren
        import re as _re
        match = _re.search(r"(KLASSIFIKATION|KLASSIFIZIERUNG)\s*:\s*(SPAM|OK)", cleaned)
        if match:
            if match.group(2) == "SPAM":

                fake = True

                confidence = 0.90

                category = "llm_spam"

                reason = "Odin klassifiziert die Mail als SPAM."

            else:

                fake = False

                confidence = 0.90

                category = "llm_ok"

                reason = "Odin klassifiziert die Mail als OK."

        else:

            raise ValueError(f"Unerwartete LLM-Antwort: {raw[:200]!r}")



        override = deterministic_spam_override(message, reason=reason)

        if override:

            fake = True

            confidence = max(confidence, override["confidence"])

            category = override["category"]

            reason = override["reason"]



        return {"fake_gewinnspiel": fake, "confidence": confidence, "category": category, "reason": reason}



    except ConnectionError as ce:

        print(f"WARNUNG: LLM-Verbindung fehlgeschlagen. Führe Fallback aus: {ce}")

        override = deterministic_spam_override(message)

        if override:

            return {**override, "confidence": 0.90}

        return {"fake_gewinnspiel": False, "confidence": 0.0, "category": "llm_unavailable", "reason": str(ce)}

    except Exception as e:

        override = deterministic_spam_override(message)

        if override:

            return {**override, "confidence": 0.90}

        return {"fake_gewinnspiel": False, "confidence": 0.0, "category": "analysefehler", "reason": f"Analysefehler: {type(e).__name__}: {e}"}



def append_fakewin_log(entries):
    now = datetime.now(timezone.utc).isoformat()
    with FAKEWIN_LOG_FILE.open("a", encoding="utf-8") as f:
        for entry in entries:
            entry = dict(entry)
            entry["logged_at"] = now
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")


# --- SPAM-SENDER-LOG & BLOCKLISTEN-KANDIDATEN ---

# Mailservices, die normale Menschen privat nutzen - deren Domains
# zaehlen nicht als Spam-Indiz fuer eine Blockierung.
CONSUMER_MAIL_DOMAINS = {
    "outlook.com", "outlook.de", "outlook.at", "outlook.ch",
    "hotmail.com", "hotmail.de", "hotmail.at", "hotmail.ch",
    "hotmail.co.uk", "hotmail.fr", "hotmail.es", "hotmail.it",
    "live.com", "live.de", "live.at", "live.ch", "live.co.uk", "live.nl",
    "msn.com",
    "gmail.com", "googlemail.com",
    "web.de", "gmx.net", "gmx.de", "gmx.at", "gmx.ch", "gmx.info",
    "yahoo.com", "yahoo.de", "yahoo.co.uk", "ymail.com", "rocketmail.com",
    "icloud.com", "me.com", "mac.com",
    "t-online.de", "freenet.de", "onlinehome.de", "arcor.de",
    "posteo.de", "proton.me", "protonmail.com", "pm.me",
    "bluewin.ch", "gmx.at", "a1.net", "unitybox.de", "email.at",
}


def append_spam_sender_log(msg, result):
    """Schreibt jede als SPAM verschobene Mail mit Absender in die Liste."""
    entry = {
        "logged_at": datetime.now(timezone.utc).isoformat(),
        "sender": sender_address(msg),
        "domain": sender_domain(msg),
        "subject": msg.get("subject", ""),
        "category": result.get("category", ""),
        "reason": result.get("reason", ""),
    }
    with SPAM_SENDER_LOG_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")


def spam_domain_analysis(min_count=3):
    """Analyse: Domains aus dem Spam-Sender-Log zaehlen.

    Domains mit mehr als min_count-1 Treffern (Default: >2) und ohne
    Consumer-Mailservice werden als Blocklisten-Kandidaten markiert und
    nach blocklist_candidates.txt geschrieben (uebernimmt sie nicht
    automatisch in die aktive Blockliste).
    """
    if not SPAM_SENDER_LOG_FILE.exists():
        print("Noch kein Spam-Sender-Log vorhanden - laeuft nach dem naechsten Job.")
        return

    counts = {}
    senders = {}
    with SPAM_SENDER_LOG_FILE.open(encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            domain = (entry.get("domain") or "").strip().lower()
            if not domain:
                continue
            counts[domain] = counts.get(domain, 0) + 1
            senders.setdefault(domain, set()).add(entry.get("sender", ""))

    blocked = load_blocklist()
    candidates = []
    for domain, count in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])):
        consumer = domain in CONSUMER_MAIL_DOMAINS or any(
            domain.endswith("." + c) for c in CONSUMER_MAIL_DOMAINS
        )
        already_blocked = domain_matches(domain, blocked)
        if count >= min_count and not consumer and not already_blocked:
            candidates.append((domain, count))

    print(f"Gesamt geloggte Spam-Sender: {sum(counts.values())} Mails, {len(counts)} Domains")
    print(f"Schwellwert: mehr als {min_count - 1} Treffer (>= {min_count})\n")
    print(f"{'Domain':<45} {'Treffer':>7}  Status")
    for domain, count in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])):
        consumer = domain in CONSUMER_MAIL_DOMAINS or any(
            domain.endswith("." + c) for c in CONSUMER_MAIL_DOMAINS
        )
        already_blocked = domain_matches(domain, blocked)
        if consumer:
            status = "Consumer-Mail (ignoriert)"
        elif already_blocked:
            status = "bereits blockiert"
        elif count >= min_count:
            status = ">>> KANDIDAT"
        else:
            status = ""
        print(f"{domain:<45} {count:>7}  {status}")

    if candidates:
        lines = [f"{domain}  # {count} Spam-Treffer" for domain, count in candidates]
        BLOCKLIST_CANDIDATES_FILE.write_text(
            "# Kandidaten fuer die Blockliste (automatische Analyse, manuell pruefen!\n"
            "# Uebernahme mit: outlook-mail add-domain <domain>)\n"
            + "\n".join(lines) + "\n",
            encoding="utf-8",
        )
        print(f"\n{len(candidates)} Kandidaten geschrieben nach {BLOCKLIST_CANDIDATES_FILE}")
    else:
        print("\nKeine neuen Kandidaten (noch keine Domain mit genug Treffern).")


# --- HAUPT-PIPELINE ---

def clean_junk_pipeline(limit, apply, model=None):
    messages = graph_get("/me/mailFolders/junkemail/messages", params={"$top": limit, "$select": "id,subject,from,receivedDateTime,bodyPreview,body"}).get("value", [])
    blocked = 0
    ai_deleted = 0
    scanned = 0
    log_entries = []

    for msg in messages:
        domain = sender_domain(msg)
        if domain_matches(domain, load_blocklist()):
            if apply:
                graph_move_to_deleted(msg["id"])
                blocked += 1
                log_entries.append({"message_id": msg.get("id"), "subject": msg.get("subject", ""), "action": "blocklist_deleted", "domain": domain})

    if not llama_cpp_available():
        if apply:
            update_stats(blocklist_deleted=blocked, ai_moved_to_trash=0)
        return {"ok": True, "total": len(messages), "blocklist_deleted": blocked, "ai_moved_to_trash": 0, "llm_available": False, "message": "Blacklist abgearbeitet; llama.cpp nicht erreichbar, KI-Scan übersprungen."}

    blocked_ids = {e["message_id"] for e in log_entries}
    for msg in messages:
        if msg.get("id") in blocked_ids:
            continue
        scanned += 1
        result = classify_fakewin(msg, model=model)
        if result.get("fake_gewinnspiel", result.get("is_fakewin", result.get("hit", False))):
            if apply:
                graph_move_to_deleted(msg["id"])
                ai_deleted += 1
                action = "ai_moved_to_trash"
                append_spam_sender_log(msg, result)
            else:
                action = "ai_detected"
            log_entries.append({"message_id": msg.get("id"), "subject": msg.get("subject", ""), "action": action, "reason": result.get("reason", "")})

    if log_entries:
        append_fakewin_log(log_entries)
    if apply:
        update_stats(blocklist_deleted=blocked, ai_moved_to_trash=ai_deleted)
    return {"ok": True, "total": len(messages), "scanned": scanned, "blocklist_deleted": blocked, "ai_moved_to_trash": ai_deleted, "llm_available": True}


def auth_test():

    data = graph_get(

        "/me/mailFolders/junkemail",

        params={"$select": "id,displayName,totalItemCount,unreadItemCount"},

    )

    print(json.dumps(data, ensure_ascii=False, indent=2))


def read_junk(limit, json_output=False):

    data = graph_get(

        "/me/mailFolders/junkemail/messages",

        params={

            "$top": str(limit),

            "$select": "id,subject,from,sender,receivedDateTime,bodyPreview",

            "$orderby": "receivedDateTime desc",

        },

    )



    messages = []

    for msg in data.get("value", []):

        messages.append({

            "id": msg.get("id"),

            "receivedDateTime": msg.get("receivedDateTime"),

            "from": sender_address(msg),

            "domain": sender_domain(msg),

            "subject": msg.get("subject", ""),

            "bodyPreview": msg.get("bodyPreview", ""),

        })



    if json_output:

        print(json.dumps(messages, ensure_ascii=False, indent=2))

        return



    for item in messages:

        print("-" * 80)

        print(f"Von:     {item['from']}")

        print(f"Domain:  {item['domain']}")

        print(f"Datum:   {item['receivedDateTime']}")

        print(f"Betreff: {item['subject']}")

        print(f"Text:    {item['bodyPreview'][:250]}")



    print("-" * 80)

    print(f"Anzahl: {len(messages)}")


def add_domain(domain):

    domain = normalize_domain(domain)



    existing = set()

    if BLOCKLIST_FILE.exists():

        for line in BLOCKLIST_FILE.read_text(encoding="utf-8").splitlines():

            line = line.strip().lower()

            if line and not line.startswith("#"):

                existing.add(normalize_domain(line))



    already = domain in existing

    existing.add(domain)



    BLOCKLIST_FILE.write_text("\n".join(sorted(existing)) + "\n", encoding="utf-8")



    if already:

        print(f"Schon vorhanden: {domain}")

    else:

        print(f"Hinzugefügt: {domain}")


def list_domains():

    domains = sorted(load_blocklist())

    for domain in domains:

        print(domain)

    print(f"Anzahl: {len(domains)}")

class Handler(BaseHTTPRequestHandler):
    def send_json(self, status, data):
        body = json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def authorized(self):
        if self.path.startswith("/health"):
            return True
        supplied = self.headers.get("X-Bridge-Token", "")
        return supplied == load_token()

    def do_GET(self):
        if not self.authorized():
            self.send_json(403, {"ok": False, "error": "forbidden"})
            return

        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        path = parsed.path

        try:
            if path == "/health":
                self.send_json(200, {"ok": True, "service": "outlook-bridge"})
                return

            if path == "/auth-test":
                self.send_json(200, run_outlook(["auth-test"]))
                return

            if path == "/read-junk":
                limit = safe_limit(get_one(qs, "limit", "10"), default=10)
                self.send_json(200, read_junk(limit, json_output=True))
                return

            if path == "/add-domain":
                domain = get_one(qs, "domain", "").strip().lower()
                if not valid_domain(domain):
                    self.send_json(400, {"ok": False, "error": "invalid domain"})
                    return
                self.send_json(200, run_outlook(["add-domain", domain]))
                return

            if path == "/list-domains":
                self.send_json(200, run_outlook(["list-domains"]))
                return

            if path == "/clean-junk":
                limit = safe_limit(get_one(qs, "limit", "100"), default=100)
                apply_flag = get_one(qs, "apply", "false").lower() in ("1", "true", "yes", "ja")
                self.send_json(200, run_outlook(["clean-junk-pipeline", str(limit), "true" if apply_flag else "false", get_one(qs, "model", None)]))
                return
            
            if path == "/scan-junk-fakewins":
                limit = safe_limit(get_one(qs, "limit", "50"), default=50)
                threshold = float(get_one(qs, "threshold", "0.85"))
                apply_flag = get_one(qs, "apply", "false").lower() in ("1", "true", "yes", "ja")
                self.send_json(200, run_outlook(["scan-junk-fakewins", str(limit), str(threshold), "true" if apply_flag else "false", "true" if 'json' in qs else "false", get_one(qs, "model", None)]))
                return

            self.send_json(404, {"ok": False, "error": "not found"})

        except Exception as e:
            self.send_json(500, {"ok": False, "error": str(e)})

    def do_POST(self):
        self.send_json(501, {"ok": False, "error": "Method not implemented"})


# --- HILFSFUNKTIONEN (Zur Vermeidung von Duplikaten) ---

def safe_limit(value, default=10, maximum=500):
    try:
        n = int(value)
    except Exception:
        n = default
    return max(1, min(n, maximum))

def get_one(qs, key, default=""):
    return qs.get(key, [default])[0]

def valid_domain(domain):
    return re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", domain or "") is not None

# --- MAIN EXECUTION ---

def main():
    parser = argparse.ArgumentParser(prog="outlook-mail")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("auth-test")
    p_read = sub.add_parser("read-junk")
    p_read.add_argument("--limit", type=int, default=5)
    p_read.add_argument("--json", action="store_true")
    p_add = sub.add_parser("add-domain")
    p_add.add_argument("domain")
    sub.add_parser("list-domains")
    p_stats = sub.add_parser("stats")
    p_stats.add_argument("--json", action="store_true")
    p_clean = sub.add_parser("clean-junk")
    p_clean.add_argument("--limit", type=int, default=100)
    p_clean.add_argument("--apply", action="store_true")
    p_clean.add_argument("--model", default=None)
    p_scan = sub.add_parser("scan-junk-fakewins")
    p_scan.add_argument("--limit", type=int, default=50)
    p_scan.add_argument("--threshold", type=float, default=0.85)
    p_scan.add_argument("--apply", action="store_true")
    p_scan.add_argument("--json", action="store_true")
    p_scan.add_argument("--model", default=None)
    p_spamdom = sub.add_parser("spam-domain-analysis")
    p_spamdom.add_argument("--min-count", type=int, default=3, help="Schwelle: Domain muss >= min-count Treffer haben (Default 3 = 'mehr als 2')")
    
    args = parser.parse_args()
    
    if args.command == "auth-test":
        auth_test()
    elif args.command == "read-junk":
        read_junk(args.limit, args.json)
    elif args.command == "add-domain":
        add_domain(args.domain)
    elif args.command == "list-domains":
        list_domains()
    elif args.command == "stats":
        show_stats(args.json)
    elif args.command == "clean-junk":
        # *** NEUE PIPELINE AKTIVIERT ***
        # Wir nutzen die Pipeline, die zuerst Blacklist, dann LLM prüft.
        # Wir übergeben model=args.model, falls dieser gesetzt wurde.
        print(json.dumps(clean_junk_pipeline(args.limit, args.apply if args.apply else False, getattr(args, "model", None)), ensure_ascii=False, indent=2))
    elif args.command == "scan-junk-fakewins":
        scan_junk_fakewins(args.limit, args.threshold, args.apply, args.json, args.model)
    elif args.command == "spam-domain-analysis":
        spam_domain_analysis(min_count=args.min_count)

if __name__ == "__main__":
    main()
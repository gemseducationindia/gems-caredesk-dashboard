"""CareDesk dashboard: pull CareDesk (read only), then write one encrypted data file per Reports Hub login.

    CAREDESK_URL=... CAREDESK_TOKEN=key:secret python build.py _site

Only GET requests are made to CareDesk. Nothing is written there and no email or notification is triggered.
Logins come from gemseducationindia/gems-team-productivity logins.json (the Reports Hub logins):
  admin or campuses "all"  -> every campus
  campuses [list]          -> those campuses only
  central / counsellor / service logins -> no CareDesk data (no file)
Each file holds no parent, student or staff names, phones or emails: only counts and ticket rows
(number, campus, class, category, dates, status, rating, and who holds it as a role).
File format = RSA-OAEP(SHA-256)-wrapped AES key (256 bytes) + IV (12) + AES-256-GCM(gzip(JSON)), same as the productivity dashboard.
"""
import base64, collections, datetime as dt, gzip, json, os, re, secrets, shutil, sys, urllib.parse, urllib.request
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HERE = os.path.dirname(os.path.abspath(__file__))
URL = os.environ.get("CAREDESK_URL", "https://caredesk.gemseducationindia.com").rstrip("/")
TOKEN = os.environ["CAREDESK_TOKEN"].strip()   # a pasted secret can end with a newline
LOGINS = "https://raw.githubusercontent.com/gemseducationindia/gems-team-productivity/main/logins.json"
IST = dt.timezone(dt.timedelta(hours=5, minutes=30))


def get(path, **params):
    q = urllib.parse.urlencode({k: json.dumps(v) if isinstance(v, (list, dict)) else v for k, v in params.items()})
    req = urllib.request.Request(f"{URL}{path}?{q}", headers={"Authorization": f"token {TOKEN}", "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=90) as r:
        return json.load(r)


def rows(doctype, fields, filters=None):
    try:
        return get("/api/resource/" + urllib.parse.quote(doctype), fields=fields, filters=filters or [], limit_page_length=0)["data"]
    except urllib.error.HTTPError as e:
        print(f"{doctype}: HTTP {e.code} (no access)")
        return []


def ts(s):
    # Frappe datetimes are site time (IST); keep epoch seconds
    if not s: return None
    s = str(s)[:19]
    fmt = "%Y-%m-%d %H:%M:%S" if " " in s else "%Y-%m-%d"
    return int(dt.datetime.strptime(s, fmt).replace(tzinfo=IST).timestamp())


def short(name):
    s = name.replace("GEMS Millennium School - ", "GMS ").replace("GEMS Modern Academy - ", "GMA ").replace("GEMS School of Excellence - ", "GSE ")
    return s


def brand(name):
    return "gold" if "Modern Academy" in name else "navy" if "School of Excellence" in name else "maroon"


# ---------- pull ----------
students = rows("CareDesk Student", ["school"])
classes = rows("CareDesk Class", ["name", "school", "grade", "section", "class_teacher", "coordinators", "hidden"])
teams = [t["name"] for t in rows("HD Team", ["name"])]
schools = sorted({t for t in teams if t.startswith("GEMS ") and " - " in t and not t.endswith(" - Principal") and t != "GEMS Management"})
principals = {}
for t in teams:
    if t.endswith(" - Principal"):
        try:
            principals[t[: -len(" - Principal")]] = {u.get("user") for u in get("/api/resource/HD%20Team/" + urllib.parse.quote(t))["data"].get("users", [])}
        except Exception:
            pass
cls_by = {c["name"]: c for c in classes}

T_FIELDS = ["name", "creation", "status", "status_category", "ticket_type", "school", "agent_group", "caredesk_class", "student_class",
            "request_type", "requester_type", "first_responded_on", "resolution_date", "resolution_by", "agreement_status",
            "feedback_rating", "_assign", "class_teacher", "class_coordinators"]
tickets_raw = rows("HD Ticket", T_FIELDS)
access = bool(tickets_raw)

def holder(t):
    # who has the ticket, as a role (never a name)
    try: a = json.loads(t.get("_assign") or "[]")
    except ValueError: a = []
    if not a: return "Unassigned"
    u = a[0]
    if u and u == t.get("class_teacher"): return "Class teacher"
    if u and u in (t.get("class_coordinators") or ""): return "Coordinator"
    if u in principals.get(t.get("school") or "", set()): return "Principal"
    return "School team"

now = int(dt.datetime.now(IST).timestamp())
tickets = []   # [id, school, class, type, request, created, first_resp, resolved, status, past_sla, sla_met, rating, with]
if access:
    for t in tickets_raw:
        cr, fr, rs = ts(t["creation"]), ts(t.get("first_responded_on")), ts(t.get("resolution_date"))
        cat = t.get("status_category") or ("Resolved" if t["status"] in ("Resolved", "Closed") else "Open")
        done = cat == "Resolved"
        due = ts(t.get("resolution_by"))
        past = (not done) and ((t.get("agreement_status") == "Failed") or (due is not None and now > due))
        met = None if not done else (t.get("agreement_status") != "Failed" and (due is None or (rs or 0) <= due))
        c = cls_by.get(t.get("caredesk_class") or "")
        klass = f"{c['grade']} {c['section']}".strip() if c else (t.get("student_class") or "")
        rating = round(float(t["feedback_rating"]) * 5, 1) if t.get("feedback_rating") else None
        tickets.append([t["name"], t.get("school") or t.get("agent_group") or "", klass, t.get("ticket_type") or "Unspecified",
                        t.get("request_type") or "", cr, fr, rs if done else None, t["status"], past, met, rating, holder(t)])
else:
    # no ticket access for this key: rebuild ticket counts from the email trail (no campus, no status)
    comms = rows("Communication", ["reference_name", "creation", "sent_or_received", "subject"], [["reference_doctype", "=", "HD Ticket"]])
    by = collections.defaultdict(list)
    for m in comms: by[m["reference_name"]].append(m)
    for tid, ms in by.items():
        ms.sort(key=lambda m: m["creation"])
        first_in = next((m for m in ms if m["sent_or_received"] == "Received"), ms[0])
        cr = ts(first_in["creation"])
        reply = next((m for m in ms if m["sent_or_received"] == "Sent" and ts(m["creation"]) >= cr), None)
        cat = re.sub(r"^((re|fwd?)\s*:\s*)+", "", first_in["subject"] or "", flags=re.I).split(":")[0].strip() or "Unspecified"
        tickets.append([tid, "", "", cat, "", cr, ts(reply["creation"]) if reply else None, None, "", False, None, None, ""])
tickets.sort(key=lambda r: r[5] or 0)

n_students = collections.Counter(s["school"] for s in students)
n_classes = collections.Counter(c["school"] for c in classes if not c.get("hidden"))
print(f"{len(students)} students, {len(classes)} classes, {len(tickets)} tickets ({'full' if access else 'from email trail'})")

# ---------- encrypt per login ----------
def payload(allowed, role):
    camp = [s for s in schools if (allowed is None or s in allowed) and (n_students[s] or any(t[1] == s for t in tickets))]
    if allowed is not None and not camp: return None
    idx = {s: i for i, s in enumerate(camp)}
    tk = [[r[0], idx[r[1]]] + r[2:] for r in tickets if r[1] in idx] if access else \
         ([[r[0], -1] + r[2:] for r in tickets] if allowed is None else [])
    return {"gen": now, "role": role, "access": access,
            "campuses": [{"n": s, "s": short(s), "b": brand(s), "st": n_students[s], "cl": n_classes[s]} for s in camp],
            "tickets": tk}

if os.environ.get("CAREDESK_DUMP"):   # local check only: the all-campus payload, unencrypted
    json.dump(payload(None, "corporate"), open(os.environ["CAREDESK_DUMP"], "w"))

with urllib.request.urlopen(LOGINS + "?t=" + str(now), timeout=60) as r:
    logins = json.load(r)
out = sys.argv[1] if len(sys.argv) > 1 else "_site"
if os.path.exists(out): shutil.rmtree(out)
shutil.copytree(os.path.join(HERE, "site"), out)
os.makedirs(os.path.join(out, "d"))
index = {}
for u, e in logins.items():
    c = e.get("campuses")
    if e.get("service"): continue
    if e.get("admin") or c == "all": data = payload(None, "corporate")
    elif isinstance(c, list): data = payload(set(c), "school")
    else: continue
    if not data: continue
    k, iv = secrets.token_bytes(32), secrets.token_bytes(12)
    pub = serialization.load_der_public_key(base64.b64decode(e["pub"]))
    wrapped = pub.encrypt(k, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
    blob = gzip.compress(json.dumps(data, separators=(",", ":")).encode(), mtime=0)
    open(os.path.join(out, "d", u[:16] + ".enc"), "wb").write(wrapped + iv + AESGCM(k).encrypt(iv, blob, None))
    index[u] = True
    print(f"{u[:8]}: {data['role']}, {len(data['campuses'])} campuses, {len(data['tickets'])} tickets")
open(os.path.join(out, ".nojekyll"), "w").close()
print(f"{len(index)} logins written")

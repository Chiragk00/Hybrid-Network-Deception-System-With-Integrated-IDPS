from datetime import datetime, timezone
from functools import wraps
from flask import Flask, Response, jsonify, redirect, render_template, request, session, url_for
import ipaddress
import csv
import json
import io
import os
import re
import subprocess
import textwrap
import time
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

APP_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(APP_DIR)


# Load local environment variables before the Flask app is configured.
def load_local_env():
 env_path = os.path.join(APP_DIR, ".env")
 if not os.path.exists(env_path):
  return

 try:
  with open(env_path, "r", encoding="utf-8") as env_file:
   for raw_line in env_file:
    line = raw_line.strip()
    if not line or line.startswith("#") or "=" not in line:
     continue

    key, value = line.split("=", 1)
    key = key.strip()
    value = value.strip().strip('"').strip("'")
    if key:
     os.environ.setdefault(key, value)
 except OSError:
  return


load_local_env()

app = Flask(
 __name__,
 template_folder=APP_DIR,
 static_folder=APP_DIR,
 static_url_path="/static",
)
app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY", "change-this-dashboard-secret")
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

# ---------------------------------------------------------
# MySQL settings
# These are used through the mysql command-line client.
# This avoids Python mysql connector SSL issues on the VM.
# ---------------------------------------------------------
MYSQL_HOST = os.environ.get("MYSQL_HOST", "").strip()
MYSQL_PORT = os.environ.get("MYSQL_PORT", "").strip()
MYSQL_USER = os.environ.get("MYSQL_USER", "adaptive_user")
MYSQL_PASS = os.environ.get("MYSQL_PASS", "StrongPass123!")
MYSQL_DB = os.environ.get("MYSQL_DB", "hybrid_security")
MYSQL_COMMAND = os.environ.get("MYSQL_COMMAND", "mysql")
DASHBOARD_USERNAME = os.environ.get("DASHBOARD_USERNAME", "Chirag")
DASHBOARD_PASSWORD = os.environ.get("DASHBOARD_PASSWORD", "Chirag10")
DASHBOARD_REPORT_TITLE = "Hybrid Network Deception System Report"
# Set VIRUSTOTAL_API_KEY in the environment or a local .env file.
VIRUSTOTAL_API_KEY = os.environ.get("VIRUSTOTAL_API_KEY", "").strip()
VIRUSTOTAL_IP_LOOKUP_URL = "https://www.virustotal.com/api/v3/ip_addresses/{ip}"
VIRUSTOTAL_GUI_IP_URL = "https://www.virustotal.com/gui/ip-address/{ip}/detection"
try:
 VIRUSTOTAL_TIMEOUT_SECONDS = int(os.environ.get("VIRUSTOTAL_TIMEOUT_SECONDS", "10").strip() or "10")
except ValueError:
 VIRUSTOTAL_TIMEOUT_SECONDS = 10
try:
 VIRUSTOTAL_CACHE_TTL_SECONDS = max(60, int(os.environ.get("VIRUSTOTAL_CACHE_TTL_SECONDS", "600").strip() or "600"))
except ValueError:
 VIRUSTOTAL_CACHE_TTL_SECONDS = 600
VIRUSTOTAL_IP_CACHE = {}


class VirusTotalLookupError(Exception):
 def __init__(self, message, status_code=502):
  super().__init__(message)
  self.status_code = status_code


# Report definitions keep table names and field ordering in one place.
REPORT_DEFINITIONS = {
 "suricata": {
 "filename": "suricata-alerts",
 "table": "suricata_alerts",
 "time_column": "timestamp",
 "keys": ["id", "timestamp", "src_ip", "dest_ip", "signature"],
 "select_sql": """
 SELECT IFNULL(id,'-'),
 IFNULL(timestamp,'-'),
 IFNULL(src_ip,'-'),
 IFNULL(dest_ip,'-'),
 IFNULL(signature,'-')
 FROM suricata_alerts
 """
 },
 "redirected": {
 "filename": "redirected-ips",
 "table": "redirected_ips",
 "time_column": "action_time",
 "keys": ["id", "ip", "reason", "sid", "attack_count", "action_time", "status"],
 "select_sql": """
 SELECT IFNULL(id,'-'),
 IFNULL(ip,'-'),
 IFNULL(reason,'-'),
 IFNULL(sid,'-'),
 IFNULL(attack_count,'-'),
 IFNULL(action_time,'-'),
 IFNULL(status,'-')
 FROM redirected_ips
 """
 },
 "blocked": {
 "filename": "blocked-ips",
 "table": "blocked_ips",
 "time_column": "action_time",
 "keys": ["id", "ip", "reason", "sid", "attack_count", "action_time", "status"],
 "select_sql": """
 SELECT IFNULL(id,'-'),
 IFNULL(ip,'-'),
 IFNULL(reason,'-'),
 IFNULL(sid,'-'),
 IFNULL(attack_count,'-'),
 IFNULL(action_time,'-'),
 IFNULL(status,'-')
 FROM blocked_ips
 """
 },
 "cowrie": {
 "filename": "cowrie-logs",
 "table": "cowrie_logs",
 "time_column": "timestamp",
 "keys": ["id", "timestamp", "src_ip", "username", "password", "command"],
 "select_sql": """
 SELECT IFNULL(id,'-'),
 IFNULL(timestamp,'-'),
 IFNULL(src_ip,'-'),
 IFNULL(username,'-'),
 IFNULL(password,'-'),
 IFNULL(command,'-')
 FROM cowrie_logs
 """
 }
}

FULL_DASHBOARD_CSV_FIELDS = [
 "Report Title",
 "Generated At (UTC)",
 "Section",
 "Metric",
 "Value",
 "Label",
 "Count",
 "Record ID",
 "Timestamp",
 "Action Time",
 "Source IP",
 "Destination IP",
 "Signature",
 "IP",
 "Reason",
 "SID",
 "Attack Count",
 "Status",
 "Username",
 "Password",
 "Command",
 "Activity Title",
 "Activity Detail",
 "Activity Level",
]

REPORT_EXPORT_LABELS = {
 "suricata": "Suricata Alerts",
 "redirected": "Redirected IPs",
 "blocked": "Blocked IPs",
 "cowrie": "Cowrie Logs",
}

REPORT_EXPORT_KEYS = {
 "suricata": "suricata_alerts",
 "redirected": "redirected_ips",
 "blocked": "blocked_ips",
 "cowrie": "cowrie_logs",
}

DEFAULT_EXPORT_REPORTS = tuple(REPORT_DEFINITIONS.keys())


# Simple database status object used to surface CLI connection failures.
def new_db_status():
    return {
        "connected": True,
        "error": "",
    }


def set_db_error(db_status, message):
    if db_status is None:
        return
    db_status["connected"] = False
    if not db_status.get("error"):
        db_status["error"] = message


def is_authenticated():
    return session.get("authenticated") is True


def login_required(view_func):
    @wraps(view_func)
    def wrapped_view(*args, **kwargs):
        if not is_authenticated():
            return redirect(url_for("login"))
        return view_func(*args, **kwargs)

    return wrapped_view


# ---------------------------------------------------------
# Execute SQL query using mysql CLI and return rows
# as a list of lists.
# ---------------------------------------------------------
def run_query(query, db_status=None):
    cmd = [
        MYSQL_COMMAND,
        f"-u{MYSQL_USER}",
        f"-p{MYSQL_PASS}",
        "-B",
        "-N",
    ]

    if MYSQL_HOST:
        cmd.extend(["-h", MYSQL_HOST])
    if MYSQL_PORT:
        cmd.extend(["-P", MYSQL_PORT])

    cmd.extend(["-D", MYSQL_DB, "-e", query])

    try:
        result = subprocess.run(cmd, capture_output=True, text=True)
    except FileNotFoundError:
        message = (
            f"'{MYSQL_COMMAND}' command not found. "
            "Install the MySQL client or set MYSQL_COMMAND to the correct binary."
        )
        app.logger.error("MYSQL ERROR: %s", message)
        set_db_error(db_status, message)
        return []

    if result.returncode != 0:
        message = result.stderr.strip() or "Unknown MySQL query error."
        app.logger.error("MYSQL ERROR: %s", message)
        set_db_error(db_status, message)
        return []

    lines = result.stdout.strip().split("\n")
    return [line.split("\t") for line in lines if line.strip()]


# ---------------------------------------------------------
# Safe helper to count rows in a table
# ---------------------------------------------------------
def safe_count(table_name, db_status=None):
    rows = run_query(f"SELECT COUNT(*) FROM {table_name};", db_status=db_status)
    return int(rows[0][0]) if rows and rows[0][0].isdigit() else 0


def safe_int(value, default=0):
    try:
        return int(value)
    except Exception:
        return default


def sql_quote(value):
    return "'" + str(value).replace("\\", "\\\\").replace("'", "''") + "'"


def format_log_time(value):
    text = str(value if value not in (None, "") else "-").strip()
    if text == "-":
        return text

    text = text.replace("T", " ")
    text = re.sub(r"(Z|[+-]\d{2}:?\d{2})$", "", text)
    text = re.sub(r"\.\d+$", "", text)
    return text.strip() or "-"


def text_or_dash(value, default="-"):
    text = str(value if value not in (None, "") else default).strip()
    return text or default


def format_unix_time(value):
    try:
        timestamp = int(value)
    except (TypeError, ValueError):
        return "-"

    if timestamp < 0:
        return "-"

    try:
        return datetime.fromtimestamp(timestamp, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (OverflowError, OSError, ValueError):
        return "-"


# VirusTotal helpers handle caching, parsing, and response formatting.
def virustotal_cache_get(ip_address):
    entry = VIRUSTOTAL_IP_CACHE.get(ip_address)
    if not entry:
        return None

    if entry.get("expires_at", 0) <= time.time():
        VIRUSTOTAL_IP_CACHE.pop(ip_address, None)
        return None

    return entry.get("payload")


def virustotal_cache_set(ip_address, payload):
    VIRUSTOTAL_IP_CACHE[ip_address] = {
        "expires_at": time.time() + VIRUSTOTAL_CACHE_TTL_SECONDS,
        "payload": payload,
    }


def virustotal_error_from_response(status_code, body_text):
    fallback = f"VirusTotal returned HTTP {status_code}."
    parsed = {}

    try:
        parsed = json.loads(body_text or "{}")
    except json.JSONDecodeError:
        parsed = {}

    error_block = parsed.get("error") if isinstance(parsed, dict) else {}
    if not isinstance(error_block, dict):
        error_block = {}

    message = text_or_dash(error_block.get("message"), fallback)
    error_code = text_or_dash(error_block.get("code"), "")
    if error_code and error_code != "-":
        message = f"{message} ({error_code})"

    mapped_status = status_code if status_code in (400, 404, 429) else 502
    return VirusTotalLookupError(message, status_code=mapped_status)


def virustotal_detection_rows(results, limit=6):
    if not isinstance(results, dict):
        return []

    category_order = {
        "malicious": 0,
        "suspicious": 1,
        "harmless": 2,
        "undetected": 3,
        "timeout": 4,
    }

    rows = []
    for default_engine_name, details in results.items():
        detail_map = details if isinstance(details, dict) else {}
        category = text_or_dash(detail_map.get("category")).lower()
        result = text_or_dash(detail_map.get("result"))
        rows.append(
            {
                "engine_name": text_or_dash(detail_map.get("engine_name"), default_engine_name),
                "category": category if category != "-" else "unknown",
                "result": result,
            }
        )

    rows.sort(key=lambda item: (category_order.get(item["category"], 99), item["engine_name"].lower()))
    meaningful_rows = [
        row
        for row in rows
        if row["category"] in ("malicious", "suspicious") or row["result"] != "-"
    ]
    return (meaningful_rows or rows)[:limit]


def build_virustotal_ip_details(clean_ip, vt_payload):
    data_block = vt_payload.get("data") if isinstance(vt_payload, dict) else {}
    if not isinstance(data_block, dict):
        data_block = {}

    attributes = data_block.get("attributes")
    if not isinstance(attributes, dict):
        attributes = {}

    stats = attributes.get("last_analysis_stats")
    if not isinstance(stats, dict):
        stats = {}

    votes = attributes.get("total_votes")
    if not isinstance(votes, dict):
        votes = {}

    tags = []
    for raw_tag in attributes.get("tags") or []:
        tag = text_or_dash(raw_tag, "")
        if tag:
            tags.append(tag)

    return {
        "ip": clean_ip,
        "asn": text_or_dash(attributes.get("asn")),
        "as_owner": text_or_dash(attributes.get("as_owner")),
        "country": text_or_dash(attributes.get("country")),
        "continent": text_or_dash(attributes.get("continent")),
        "network": text_or_dash(attributes.get("network")),
        "regional_internet_registry": text_or_dash(attributes.get("regional_internet_registry")),
        "reputation": safe_int(attributes.get("reputation")),
        "last_analysis_date": format_unix_time(attributes.get("last_analysis_date")),
        "last_modification_date": format_unix_time(attributes.get("last_modification_date")),
        "whois_date": format_unix_time(attributes.get("whois_date")),
        "stats": {
            "malicious": safe_int(stats.get("malicious")),
            "suspicious": safe_int(stats.get("suspicious")),
            "harmless": safe_int(stats.get("harmless")),
            "undetected": safe_int(stats.get("undetected")),
            "timeout": safe_int(stats.get("timeout")),
        },
        "votes": {
            "malicious": safe_int(votes.get("malicious")),
            "harmless": safe_int(votes.get("harmless")),
        },
        "tags": tags,
        "detections": virustotal_detection_rows(attributes.get("last_analysis_results")),
        "permalink": VIRUSTOTAL_GUI_IP_URL.format(ip=quote(clean_ip, safe="")),
    }


def fetch_virustotal_ip_details(ip_address):
    if not VIRUSTOTAL_API_KEY:
        raise VirusTotalLookupError("VirusTotal API key is not configured on the server.", status_code=503)

    try:
        parsed_ip = ipaddress.ip_address(str(ip_address or "").strip())
        clean_ip = str(parsed_ip)
    except ValueError:
        raise VirusTotalLookupError("Invalid IP address.", status_code=400)

    if (
        parsed_ip.is_private
        or parsed_ip.is_loopback
        or parsed_ip.is_link_local
        or parsed_ip.is_multicast
        or parsed_ip.is_reserved
        or parsed_ip.is_unspecified
    ):
        raise VirusTotalLookupError(
            "VirusTotal only provides reputation context for public IP addresses. "
            f"{clean_ip} is a local or non-routable address.",
            status_code=400,
        )

    cached_payload = virustotal_cache_get(clean_ip)
    if cached_payload is not None:
        return cached_payload, True

    request_url = VIRUSTOTAL_IP_LOOKUP_URL.format(ip=quote(clean_ip, safe=""))
    request_obj = Request(
        request_url,
        headers={
            "Accept": "application/json",
            "x-apikey": VIRUSTOTAL_API_KEY,
        },
    )

    try:
        with urlopen(request_obj, timeout=VIRUSTOTAL_TIMEOUT_SECONDS) as response:
            body_text = response.read().decode("utf-8", errors="replace")
    except HTTPError as error:
        raise virustotal_error_from_response(
            error.code,
            error.read().decode("utf-8", errors="replace"),
        )
    except URLError as error:
        reason = text_or_dash(getattr(error, "reason", ""), "Network error")
        raise VirusTotalLookupError(f"VirusTotal lookup failed: {reason}", status_code=502)

    try:
        vt_payload = json.loads(body_text or "{}")
    except json.JSONDecodeError:
        raise VirusTotalLookupError("VirusTotal returned an unreadable response.", status_code=502)

    details = build_virustotal_ip_details(clean_ip, vt_payload)
    virustotal_cache_set(clean_ip, details)
    return details, False


def parse_export_date(value, end_of_day=False):
    value = str(value or "").strip()
    if not value:
        return ""

    parsed = None
    for date_format in ("%Y-%m-%dT%H:%M", "%Y-%m-%d"):
        try:
            parsed = datetime.strptime(value, date_format)
            break
        except ValueError:
            parsed = None

    if parsed is None:
        return ""
    if end_of_day and len(value) == 10:
        return parsed.strftime("%Y-%m-%d 23:59:59")
    return parsed.strftime("%Y-%m-%d %H:%M:%S")


def export_time_range_label(options):
    start_value = options.get("start_value")
    end_value = options.get("end_value")
    if start_value and end_value:
        return f"{start_value} to {end_value}"
    if start_value:
        return f"From {start_value}"
    if end_value:
        return f"Until {end_value}"
    return "All time"


def normalized_time_column(column_name):
    return f"REPLACE(CAST({column_name} AS CHAR), 'T', ' ')"


def normalize_export_options(options=None):
    source = options or {}
    raw_reports = source.get("reports")

    if raw_reports is None:
        reports = list(DEFAULT_EXPORT_REPORTS)
    else:
        if isinstance(raw_reports, str):
            raw_reports = raw_reports.split(",")

        reports = []
        for report_name in raw_reports:
            clean_name = str(report_name or "").strip()
            if clean_name in REPORT_DEFINITIONS and clean_name not in reports:
                reports.append(clean_name)

        if not reports:
            reports = list(DEFAULT_EXPORT_REPORTS)

    start_date = str(source.get("start_date") or "").strip()
    end_date = str(source.get("end_date") or "").strip()
    start_value = parse_export_date(start_date)
    end_value = parse_export_date(end_date, end_of_day=True)

    return {
        "reports": reports,
        "start_date": start_date if start_value else "",
        "end_date": end_date if end_value else "",
        "start_value": start_value,
        "end_value": end_value,
        "time_range_label": export_time_range_label(
            {"start_value": start_value, "end_value": end_value}
        ),
    }


def export_options_from_request():
    reports = []
    for value in request.args.getlist("reports"):
        reports.extend(value.split(","))

    return normalize_export_options(
        {
            "reports": reports if reports else None,
            "start_date": request.args.get("start", ""),
            "end_date": request.args.get("end", ""),
        }
    )


def report_where_clause(report_name, export_options=None, include_where=True):
    options = normalize_export_options(export_options)
    report = REPORT_DEFINITIONS.get(report_name)
    if not report:
        return ""

    conditions = []
    time_column = report.get("time_column")
    time_expression = normalized_time_column(time_column) if time_column else ""
    if time_column and options.get("start_value"):
        conditions.append(f"{time_expression} >= {sql_quote(options['start_value'])}")
    if time_column and options.get("end_value"):
        conditions.append(f"{time_expression} <= {sql_quote(options['end_value'])}")

    if not conditions:
        return ""

    prefix = "WHERE " if include_where else "AND "
    return prefix + " AND ".join(conditions)


def cowrie_meaningful_condition():
    # A Cowrie row is counted as meaningful only if it captured at least
    # one real interaction field: username, password, or command.
    return (
        "("
        "TRIM(COALESCE(username, '')) != '' "
        "OR TRIM(COALESCE(password, '')) != '' "
        "OR TRIM(COALESCE(command, '')) != ''"
        ")"
    )


def cowrie_time_conditions(export_options=None):
    options = normalize_export_options(export_options)
    conditions = []
    time_expression = normalized_time_column(REPORT_DEFINITIONS["cowrie"]["time_column"])
    if options.get("start_value"):
        conditions.append(f"{time_expression} >= {sql_quote(options['start_value'])}")
    if options.get("end_value"):
        conditions.append(f"{time_expression} <= {sql_quote(options['end_value'])}")
    return conditions


def sql_conditions_clause(conditions, include_where=True):
    cleaned = [condition for condition in conditions if condition]
    if not cleaned:
        return ""
    prefix = "WHERE " if include_where else "AND "
    return prefix + " AND ".join(cleaned)


def cowrie_activity_where_clause(export_options=None, include_where=True):
    return sql_conditions_clause(
        [cowrie_meaningful_condition(), *cowrie_time_conditions(export_options)],
        include_where=include_where,
    )


def cowrie_noise_where_clause(export_options=None, include_where=True):
    return sql_conditions_clause(
        [f"NOT {cowrie_meaningful_condition()}", *cowrie_time_conditions(export_options)],
        include_where=include_where,
    )


def count_cowrie_interactions(db_status=None, export_options=None):
    # The dashboard total should reflect unique interaction patterns,
    # not repeated copies of the same imported Cowrie event.
    rows = run_query(
        f"""
SELECT COUNT(*)
FROM (
SELECT 1
FROM cowrie_logs
{cowrie_activity_where_clause(export_options=export_options)}
GROUP BY timestamp, src_ip, username, password, command
) AS deduped_cowrie;
""",
        db_status=db_status,
    )
    return int(rows[0][0]) if rows and rows[0][0].isdigit() else 0


def load_cowrie_rows(limit=None, as_dicts=False, db_status=None, export_options=None):
    # For the table view, keep one row per unique interaction pattern and
    # use the latest row id so the newest copy stays visible.
    query = f"""
SELECT IFNULL(MAX(id), '-'),
IFNULL(timestamp, '-'),
IFNULL(src_ip, '-'),
IFNULL(username, '-'),
IFNULL(password, '-'),
IFNULL(command, '-')
FROM cowrie_logs
{cowrie_activity_where_clause(export_options=export_options)}
GROUP BY timestamp, src_ip, username, password, command
ORDER BY MAX(id) DESC
"""

    if limit is not None:
        query += f"\nLIMIT {int(limit)}"

    query += ";"
    rows = run_query(query, db_status=db_status)
    rows = format_report_rows(rows, REPORT_DEFINITIONS["cowrie"]["keys"])
    if as_dicts:
        return rows_to_dicts(rows, REPORT_DEFINITIONS["cowrie"]["keys"])
    return rows


def safe_count_report(report_name, db_status=None, export_options=None):
    report = REPORT_DEFINITIONS.get(report_name)
    if not report:
        return 0

    if report_name == "cowrie":
        return count_cowrie_interactions(db_status=db_status, export_options=export_options)

    query = f"SELECT COUNT(*) FROM {report['table']}"
    where_clause = report_where_clause(report_name, export_options=export_options)
    if where_clause:
        query += f" {where_clause}"
    query += ";"

    rows = run_query(query, db_status=db_status)
    return int(rows[0][0]) if rows and rows[0][0].isdigit() else 0


def load_summary(db_status=None, export_options=None):
    options = normalize_export_options(export_options)
    selected_reports = set(options["reports"])
    total_alerts = (
        safe_count_report("suricata", db_status=db_status, export_options=options)
        if "suricata" in selected_reports
        else 0
    )
    total_redirected = (
        safe_count_report("redirected", db_status=db_status, export_options=options)
        if "redirected" in selected_reports
        else 0
    )
    total_blocked = (
        safe_count_report("blocked", db_status=db_status, export_options=options)
        if "blocked" in selected_reports
        else 0
    )
    total_cowrie = (
        safe_count_report("cowrie", db_status=db_status, export_options=options)
        if "cowrie" in selected_reports
        else 0
    )

    return {
        "total_alerts": total_alerts,
        "total_redirected": total_redirected,
        "total_blocked": total_blocked,
        "total_cowrie": total_cowrie,
        "overall_events": total_alerts + total_redirected + total_blocked + total_cowrie,
    }


def safe_scalar(query, db_status=None, default=0):
    rows = run_query(query, db_status=db_status)
    if not rows or not rows[0]:
        return default

    value = rows[0][0]
    try:
        return int(value)
    except Exception:
        return default


def load_cowrie_diagnostics(db_status=None, export_options=None):
    # These values help explain why the raw cowrie_logs table can be
    # larger than the interaction count shown on the dashboard.
    duplicate_groups = safe_scalar(
        f"""
SELECT COUNT(*)
FROM (
SELECT timestamp, src_ip, username, password, command
FROM cowrie_logs
{cowrie_activity_where_clause(export_options=export_options)}
GROUP BY timestamp, src_ip, username, password, command
HAVING COUNT(*) > 1
) AS duplicate_rows;
""",
        db_status=db_status,
    )

    duplicate_rows = safe_scalar(
        f"""
SELECT IFNULL(SUM(row_count - 1), 0)
FROM (
SELECT COUNT(*) AS row_count
FROM cowrie_logs
{cowrie_activity_where_clause(export_options=export_options)}
GROUP BY timestamp, src_ip, username, password, command
HAVING COUNT(*) > 1
) AS duplicate_rows;
""",
        db_status=db_status,
    )

    return {
        "unique_source_ips": safe_scalar(
            f"""
SELECT COUNT(DISTINCT src_ip)
FROM cowrie_logs
{cowrie_activity_where_clause(export_options=export_options)}
AND src_ip IS NOT NULL AND src_ip != '';
""",
            db_status=db_status,
        ),
        "duplicate_groups": duplicate_groups,
        "duplicate_rows": duplicate_rows,
        "ignored_empty_rows": safe_scalar(
            f"""
SELECT COUNT(*)
FROM cowrie_logs
{cowrie_noise_where_clause(export_options=export_options)};
""",
            db_status=db_status,
        ),
    }


# ---------------------------------------------------------
# Convert mysql CLI rows into keyed dictionaries
# ---------------------------------------------------------
def rows_to_dicts(rows, keys):
    output = []
    for row in rows:
        item = {}
        for index, key in enumerate(keys):
            value = row[index] if index < len(row) else ""
            item[key] = format_log_time(value) if key in ("timestamp", "action_time") else value
        output.append(item)
    return output


def format_report_rows(rows, keys):
    time_indexes = [index for index, key in enumerate(keys) if key in ("timestamp", "action_time")]
    if not time_indexes:
        return rows

    formatted_rows = []
    for row in rows:
        formatted_row = list(row)
        for index in time_indexes:
            if index < len(formatted_row):
                formatted_row[index] = format_log_time(formatted_row[index])
        formatted_rows.append(formatted_row)
    return formatted_rows


# ---------------------------------------------------------
# Build simple bar chart data for top IPs / signatures
# ---------------------------------------------------------
def build_bar_data(rows):
    if not rows:
        return []

    counts = []
    for row in rows:
        try:
            counts.append(int(row[1]))
        except Exception:
            counts.append(0)

    max_count = max(counts) if counts else 1
    if max_count == 0:
        max_count = 1

    output = []
    for row in rows:
        label = row[0]
        try:
            count = int(row[1])
        except Exception:
            count = 0
        output.append(
            {
                "label": label,
                "count": count,
                "width": int((count / max_count) * 100),
            }
        )
    return output


def load_report_rows(report_name, limit=None, as_dicts=False, db_status=None, export_options=None):
    report = REPORT_DEFINITIONS.get(report_name)
    if not report:
        return []

    options = normalize_export_options(export_options)
    if report_name not in options["reports"]:
        return []

    if report_name == "cowrie":
        return load_cowrie_rows(
            limit=limit,
            as_dicts=as_dicts,
            db_status=db_status,
            export_options=options,
        )

    query = report["select_sql"].strip()
    where_clause = report_where_clause(report_name, export_options=options)
    if where_clause:
        query += f"\n{where_clause}"
    query += "\nORDER BY id DESC"

    if limit is not None:
        query += f"\nLIMIT {int(limit)}"

    query += ";"
    rows = run_query(query, db_status=db_status)
    rows = format_report_rows(rows, report["keys"])
    if as_dicts:
        return rows_to_dicts(rows, report["keys"])
    return rows


# ---------------------------------------------------------
# Build timeline data from Suricata timestamps
# Groups by the first 16 chars of timestamp
# ---------------------------------------------------------
def build_timeline(db_status=None, export_options=None):
    where_clause = report_where_clause("suricata", export_options=export_options, include_where=False)
    rows = run_query(
        f"""
SELECT LEFT(timestamp, 16), COUNT(*)
FROM suricata_alerts
WHERE timestamp IS NOT NULL AND timestamp != ''
{where_clause}
GROUP BY LEFT(timestamp, 16)
ORDER BY LEFT(timestamp, 16) DESC
LIMIT 10;
""",
        db_status=db_status,
    )

    if not rows:
        return []

    rows.reverse()
    counts = []
    for row in rows:
        try:
            counts.append(int(row[1]))
        except Exception:
            counts.append(0)

    max_count = max(counts) if counts else 1
    if max_count == 0:
        max_count = 1

    timeline = []
    for row in rows:
        try:
            count = int(row[1])
        except Exception:
            count = 0
        timeline.append({"label": row[0], "count": count, "height": int((count / max_count) * 100)})
    return timeline


def row_value(row, index, default="-", is_time=False):
    if index < len(row):
        value = row[index]
        if value not in (None, ""):
            return format_log_time(value) if is_time else value
    return default


def build_activity_feed(latest_alerts, redirected, blocked):
    activity_feed = []

    for row in latest_alerts[:4]:
        activity_feed.append(
            {
                "time": row_value(row, 1, is_time=True),
                "title": "Suricata Alert",
                "detail": f"{row_value(row, 2)} -> {row_value(row, 3)} | {row_value(row, 4)}",
                "level": "alert",
            }
        )

    for row in redirected[:3]:
        activity_feed.append(
            {
                "time": row_value(row, 5, is_time=True),
                "title": "Redirect Action",
                "detail": f"{row_value(row, 1)} redirected to Cowrie (SID {row_value(row, 3)})",
                "level": "redirect",
            }
        )

    for row in blocked[:3]:
        activity_feed.append(
            {
                "time": row_value(row, 5, is_time=True),
                "title": "Block Action",
                "detail": f"{row_value(row, 1)} blocked by firewall (SID {row_value(row, 3)})",
                "level": "block",
            }
        )

    return sorted(activity_feed, key=lambda item: item["time"], reverse=True)[:10]


def build_dashboard_data(report_limit=12, export_options=None):
    options = normalize_export_options(export_options)
    selected_reports = set(options["reports"])
    db_status = new_db_status()
    latest_alerts = load_report_rows("suricata", limit=report_limit, db_status=db_status, export_options=options)
    latest_cowrie = load_report_rows("cowrie", limit=report_limit, db_status=db_status, export_options=options)
    redirected = load_report_rows("redirected", limit=report_limit, db_status=db_status, export_options=options)
    blocked = load_report_rows("blocked", limit=report_limit, db_status=db_status, export_options=options)
    suricata_time_filter = report_where_clause("suricata", export_options=options, include_where=False)

    return {
        "summary": load_summary(db_status=db_status, export_options=options),
        "db_status": db_status,
        "cowrie_diagnostics": load_cowrie_diagnostics(db_status=db_status, export_options=options),
        "timeline": build_timeline(db_status=db_status, export_options=options) if "suricata" in selected_reports else [],
        "attackers": build_bar_data(
            run_query(
                f"""
SELECT src_ip, COUNT(*)
FROM suricata_alerts
WHERE src_ip IS NOT NULL AND src_ip != ''
{suricata_time_filter}
GROUP BY src_ip
ORDER BY COUNT(*) DESC
LIMIT 6;
""",
                db_status=db_status,
            )
        )
        if "suricata" in selected_reports
        else [],
        "signatures": build_bar_data(
            run_query(
                f"""
SELECT signature, COUNT(*)
FROM suricata_alerts
WHERE signature IS NOT NULL AND signature != ''
{suricata_time_filter}
GROUP BY signature
ORDER BY COUNT(*) DESC
LIMIT 6;
""",
                db_status=db_status,
            )
        )
        if "suricata" in selected_reports
        else [],
        "activity_feed": build_activity_feed(latest_alerts, redirected, blocked),
        "latest_alerts": latest_alerts,
        "latest_cowrie": latest_cowrie,
        "redirected": redirected,
        "blocked": blocked,
    }


def export_timestamp():
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


# Download helpers are shared by the CSV, JSON, and PDF export routes.
def csv_download(filename, fieldnames, rows):
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=fieldnames)
    writer.writeheader()

    for row in rows:
        writer.writerow({field: row.get(field, "") for field in fieldnames})

    response = Response(output.getvalue(), mimetype="text/csv")
    response.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
    return response


def json_download(filename, payload):
    response = Response(json.dumps(payload, indent=2), mimetype="application/json")
    response.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
    return response


def pretty_label(value):
    return str(value).replace("_", " ").title()


def build_export_payload(export_options=None):
    options = normalize_export_options(export_options)
    dashboard_data = build_dashboard_data(report_limit=None, export_options=options)
    selected_labels = [REPORT_EXPORT_LABELS[name] for name in options["reports"]]
    return {
        "generated_at": export_timestamp(),
        "filters": {
            "report_keys": options["reports"],
            "reports": selected_labels,
            "start_date": options["start_value"] or "All time",
            "end_date": options["end_value"] or "All time",
            "requested_log_time_range": options["time_range_label"],
        },
        "summary": dashboard_data["summary"],
        "db_status": dashboard_data["db_status"],
        "timeline": dashboard_data["timeline"],
        "attackers": dashboard_data["attackers"],
        "signatures": dashboard_data["signatures"],
        "activity_feed": dashboard_data["activity_feed"],
        "reports": {
            "suricata_alerts": rows_to_dicts(
                dashboard_data["latest_alerts"],
                REPORT_DEFINITIONS["suricata"]["keys"],
            ),
            "redirected_ips": rows_to_dicts(
                dashboard_data["redirected"],
                REPORT_DEFINITIONS["redirected"]["keys"],
            ),
            "blocked_ips": rows_to_dicts(
                dashboard_data["blocked"],
                REPORT_DEFINITIONS["blocked"]["keys"],
            ),
            "cowrie_logs": rows_to_dicts(
                dashboard_data["latest_cowrie"],
                REPORT_DEFINITIONS["cowrie"]["keys"],
            ),
        },
    }


def build_json_export_payload(export_options=None):
    payload = build_export_payload(export_options=export_options)
    selected_dataset_keys = [
        REPORT_EXPORT_KEYS[report_name]
        for report_name in payload["filters"]["report_keys"]
    ]
    return {
        "report_title": DASHBOARD_REPORT_TITLE,
        "generated_at_utc": payload["generated_at"],
        "filters": payload["filters"],
        "database": payload["db_status"],
        "summary": {
            "total_alerts": payload["summary"].get("total_alerts", 0),
            "total_redirected": payload["summary"].get("total_redirected", 0),
            "total_blocked": payload["summary"].get("total_blocked", 0),
            "total_cowrie": payload["summary"].get("total_cowrie", 0),
            "overall_events": payload["summary"].get("overall_events", 0),
        },
        "analytics": {
            "timeline": payload["timeline"],
            "top_attacking_ips": payload["attackers"],
            "most_frequent_signatures": payload["signatures"],
            "recent_activity_feed": payload["activity_feed"],
        },
        "datasets": {
            dataset_key: payload["reports"][dataset_key]
            for dataset_key in selected_dataset_keys
        },
    }


def build_dashboard_csv_rows(export_options=None):
    payload = build_export_payload(export_options=export_options)
    rows = []
    base_row = {
        "Report Title": DASHBOARD_REPORT_TITLE,
        "Generated At (UTC)": payload["generated_at"],
    }

    for metric, value in payload["summary"].items():
        rows.append(
            {
                **base_row,
                "Section": "Summary",
                "Metric": pretty_label(metric),
                "Value": value,
            }
        )

    rows.extend(
        [
            {
                **base_row,
                "Section": "Filters",
                "Metric": "Reports",
                "Value": ", ".join(payload["filters"]["reports"]),
            },
            {
                **base_row,
                "Section": "Filters",
                "Metric": "Requested Log Time Range",
                "Value": payload["filters"]["requested_log_time_range"],
            },
            {
                **base_row,
                "Section": "Filters",
                "Metric": "Start Date Time",
                "Value": payload["filters"]["start_date"],
            },
            {
                **base_row,
                "Section": "Filters",
                "Metric": "End Date Time",
                "Value": payload["filters"]["end_date"],
            },
        ]
    )

    for item in payload["timeline"]:
        rows.append({**base_row, "Section": "Attack Timeline", "Label": item.get("label", ""), "Count": item.get("count", "")})
    for item in payload["attackers"]:
        rows.append({**base_row, "Section": "Top Attacking IPs", "Label": item.get("label", ""), "Count": item.get("count", "")})
    for item in payload["signatures"]:
        rows.append({**base_row, "Section": "Most Frequent Signatures", "Label": item.get("label", ""), "Count": item.get("count", "")})
    for item in payload["activity_feed"]:
        rows.append(
            {
                **base_row,
                "Section": "Recent Activity Feed",
                "Timestamp": item.get("time", ""),
                "Activity Title": item.get("title", ""),
                "Activity Detail": item.get("detail", ""),
                "Activity Level": item.get("level", ""),
            }
        )

    section_map = [
        ("Suricata Alerts", payload["reports"]["suricata_alerts"]),
        ("Redirected IPs", payload["reports"]["redirected_ips"]),
        ("Blocked IPs", payload["reports"]["blocked_ips"]),
        ("Cowrie Logs", payload["reports"]["cowrie_logs"]),
    ]
    csv_field_map = {
        "id": "Record ID",
        "timestamp": "Timestamp",
        "src_ip": "Source IP",
        "dest_ip": "Destination IP",
        "signature": "Signature",
        "ip": "IP",
        "reason": "Reason",
        "sid": "SID",
        "attack_count": "Attack Count",
        "action_time": "Action Time",
        "status": "Status",
        "username": "Username",
        "password": "Password",
        "command": "Command",
        "title": "Activity Title",
        "detail": "Activity Detail",
        "level": "Activity Level",
        "label": "Label",
        "count": "Count",
        "metric": "Metric",
        "value": "Value",
    }

    for section, records in section_map:
        for item in records:
            row = {**base_row, "Section": section}
            for field, export_field in csv_field_map.items():
                if field in item:
                    row[export_field] = item.get(field, "")
            rows.append(row)

    return rows


def build_summary_csv_rows(export_options=None):
    summary = load_summary(export_options=export_options)
    generated_at = export_timestamp()
    return [
        {
            "Report Title": DASHBOARD_REPORT_TITLE,
            "Generated At (UTC)": generated_at,
            "Total Alerts": summary.get("total_alerts", 0),
            "Total Redirected": summary.get("total_redirected", 0),
            "Total Blocked": summary.get("total_blocked", 0),
            "Total Cowrie": summary.get("total_cowrie", 0),
            "Overall Events": summary.get("overall_events", 0),
        }
    ]


def report_line(key, value):
    pretty_key = key.replace("_", " ").title()
    if key in ("timestamp", "action_time"):
        value = format_log_time(value)
    safe_value = str(value if value not in (None, "") else "-")
    return f"{pretty_key}: {safe_value}"


def ordered_record_items(record):
    preferred_keys = ["timestamp", "action_time"]
    ordered_keys = [key for key in preferred_keys if key in record]
    ordered_keys.extend(key for key in record if key not in ordered_keys)
    return [(key, record[key]) for key in ordered_keys]


def pdf_safe_text(value):
    text = str(value if value not in (None, "") else "-")
    text = text.replace("\r", " ").replace("\n", " ")
    text = " ".join(text.split())
    text = text.encode("latin-1", "replace").decode("latin-1")
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def wrap_pdf_text(prefix, text, width=92):
    clean_text = str(text if text not in (None, "") else "-")
    clean_text = clean_text.replace("\r", " ").replace("\n", " ")
    clean_text = " ".join(clean_text.split())
    wrapped = textwrap.wrap(
        f"{prefix}{clean_text}",
        width=width,
        break_long_words=True,
        break_on_hyphens=False,
    )
    return wrapped or [prefix.strip() or "-"]


PDF_THEME = {
 "ink": "#0f172a",
 "muted": "#64748b",
 "line": "#e2e8f0",
 "blue_fill": "#eff6ff",
 "blue_line": "#bfdbfe",
 "blue_text": "#1d4ed8",
 "amber_fill": "#fffbeb",
 "amber_line": "#fde68a",
 "amber_text": "#b45309",
 "red_fill": "#fef2f2",
 "red_line": "#fecaca",
 "red_text": "#b91c1c",
 "orange_fill": "#fff7ed",
 "orange_line": "#fed7aa",
 "orange_text": "#c2410c",
 "gray_fill": "#f8fafc",
 "gray_line": "#cbd5e1",
 "gray_text": "#475569",
 "purple_text": "#7c3aed",
}


def pdf_color_value(color):
    if isinstance(color, tuple):
        return color

    clean = color.lstrip("#")
    return (
        int(clean[0:2], 16) / 255,
        int(clean[2:4], 16) / 255,
        int(clean[4:6], 16) / 255,
    )


def pdf_color_command(color, stroke=False):
    red, green, blue = pdf_color_value(color)
    operator = "RG" if stroke else "rg"
    return f"{red:.3f} {green:.3f} {blue:.3f} {operator}"


def wrap_pdf_text_for_width(text, font_size, max_width, prefix=""):
    clean_text = str(text if text not in (None, "") else "-")
    clean_text = clean_text.replace("\r", " ").replace("\n", " ")
    clean_text = " ".join(clean_text.split())
    wrapped_text = f"{prefix}{clean_text}"
    approx_char_width = max(font_size * 0.52, 1)
    max_chars = max(12, int(max_width / approx_char_width))
    wrapped = textwrap.wrap(
        wrapped_text,
        width=max_chars,
        break_long_words=True,
        break_on_hyphens=False,
    )
    return wrapped or [prefix.strip() or "-"]


def pdf_text_commands(text, x, y, font="F1", size=10, color=PDF_THEME["ink"]):
    return [
        "BT",
        f"/{font} {size} Tf",
        pdf_color_command(color),
        f"1 0 0 1 {x:.2f} {y:.2f} Tm",
        f"({pdf_safe_text(text)}) Tj",
        "ET",
    ]


def pdf_rect_commands(x, y, width, height, fill=None, stroke=None, line_width=1):
    commands = ["q"]
    if fill is not None:
        commands.append(pdf_color_command(fill))
    if stroke is not None:
        commands.append(pdf_color_command(stroke, stroke=True))
    commands.append(f"{line_width} w")
    commands.append(f"{x:.2f} {y:.2f} {width:.2f} {height:.2f} re")

    if fill is not None and stroke is not None:
        commands.append("B")
    elif fill is not None:
        commands.append("f")
    else:
        commands.append("S")

    commands.append("Q")
    return commands


def format_pdf_metric_value(value):
    try:
        return f"{int(value):,}"
    except Exception:
        return str(value if value not in (None, "") else "-")


# PDF helpers build the report without adding extra package dependencies.
def build_dashboard_pdf_pages(title, export_options=None):
    payload = build_export_payload(export_options=export_options)
    page_width = 612
    top_y = 748
    bottom_margin = 52
    margin_x = 44
    content_width = page_width - (margin_x * 2)
    pages = []
    current_page = []
    cursor_y = top_y

    def start_page():
        nonlocal current_page, cursor_y
        current_page = []
        pages.append(current_page)
        cursor_y = top_y

    def add_commands(commands):
        current_page.extend(commands)

    def ensure_space(height):
        nonlocal cursor_y
        if not pages:
            start_page()
        if cursor_y - height < bottom_margin:
            start_page()
            draw_page_header(compact=True)

    def draw_text(text, x, y, font="F1", size=10, color=PDF_THEME["ink"]):
        add_commands(pdf_text_commands(text, x, y, font=font, size=size, color=color))

    def draw_rect(x, y, width, height, fill=None, stroke=None, line_width=1):
        add_commands(pdf_rect_commands(x, y, width, height, fill=fill, stroke=stroke, line_width=line_width))

    def draw_page_header(compact=False):
        nonlocal cursor_y
        heading_size = 16 if not compact else 13
        meta_size = 9 if not compact else 8.5
        draw_text(title, margin_x, cursor_y, font="F2", size=heading_size, color=PDF_THEME["ink"])
        cursor_y -= 24 if not compact else 18
        draw_text(
            f"Generated At (UTC): {payload['generated_at']}",
            margin_x,
            cursor_y,
            font="F1",
            size=meta_size,
            color=PDF_THEME["muted"],
        )
        cursor_y -= 16
        draw_text(
            f"Reports: {', '.join(payload['filters']['reports'])}",
            margin_x,
            cursor_y,
            font="F1",
            size=meta_size,
            color=PDF_THEME["muted"],
        )
        cursor_y -= 16
        draw_text(
            f"Requested Log Time Range: {payload['filters']['requested_log_time_range']}",
            margin_x,
            cursor_y,
            font="F1",
            size=meta_size,
            color=PDF_THEME["muted"],
        )
        cursor_y -= 16
        draw_rect(margin_x, cursor_y, content_width, 1.2, fill=PDF_THEME["line"])
        cursor_y -= 22

    def draw_section_heading(text, accent_color):
        nonlocal cursor_y
        ensure_space(30)
        draw_text(text, margin_x, cursor_y, font="F2", size=12, color=PDF_THEME["ink"])
        cursor_y -= 8
        draw_rect(margin_x, cursor_y, 88, 2.5, fill=accent_color)
        cursor_y -= 20

    def draw_metric_card(x, top, width, height, label, value, fill, stroke, accent):
        bottom = top - height
        draw_rect(x, bottom, width, height, fill=fill, stroke=stroke)
        draw_text(label, x + 14, top - 19, font="F2", size=9, color=accent)
        draw_text(
            format_pdf_metric_value(value),
            x + 14,
            bottom + 18,
            font="F2",
            size=18,
            color=PDF_THEME["ink"],
        )

    def draw_summary_cards(summary):
        nonlocal cursor_y
        draw_section_heading("Summary", PDF_THEME["blue_text"])
        ensure_space(232)

        card_gap = 14
        card_height = 68
        card_width = (content_width - card_gap) / 2
        cards = [
            ("Total Alerts", summary.get("total_alerts", 0), PDF_THEME["blue_fill"], PDF_THEME["blue_line"], PDF_THEME["blue_text"]),
            ("Total Redirected", summary.get("total_redirected", 0), PDF_THEME["amber_fill"], PDF_THEME["amber_line"], PDF_THEME["amber_text"]),
            ("Total Blocked", summary.get("total_blocked", 0), PDF_THEME["red_fill"], PDF_THEME["red_line"], PDF_THEME["red_text"]),
            ("Total Cowrie", summary.get("total_cowrie", 0), PDF_THEME["orange_fill"], PDF_THEME["orange_line"], PDF_THEME["orange_text"]),
        ]

        grid_top = cursor_y
        for index, card in enumerate(cards):
            row = index // 2
            col = index % 2
            card_x = margin_x + (col * (card_width + card_gap))
            card_top = grid_top - (row * (card_height + 12))
            draw_metric_card(card_x, card_top, card_width, card_height, *card)

        overall_top = grid_top - (2 * (card_height + 12))
        draw_metric_card(
            margin_x,
            overall_top,
            content_width,
            card_height,
            "Overall Events",
            summary.get("overall_events", 0),
            PDF_THEME["gray_fill"],
            PDF_THEME["gray_line"],
            PDF_THEME["gray_text"],
        )
        cursor_y = overall_top - card_height - 24

    def draw_list_section(heading, items, accent_color, empty_message, formatter):
        nonlocal cursor_y
        draw_section_heading(heading, accent_color)

        if not items:
            ensure_space(20)
            draw_text(empty_message, margin_x, cursor_y, font="F1", size=10, color=PDF_THEME["muted"])
            cursor_y -= 24
            return

        for item in items:
            lines = wrap_pdf_text_for_width(formatter(item), 10, content_width - 22)
            required_height = (len(lines) * 14) + 8
            ensure_space(required_height)
            draw_rect(margin_x + 2, cursor_y - 5, 6, 6, fill=accent_color)
            line_y = cursor_y
            for line in lines:
                draw_text(line, margin_x + 18, line_y, font="F1", size=10, color=PDF_THEME["ink"])
                line_y -= 14
            cursor_y = line_y - 4
        cursor_y -= 4

    def draw_record_section(heading, records, accent_color):
        nonlocal cursor_y
        draw_section_heading(heading, accent_color)

        if not records:
            ensure_space(20)
            draw_text("No records available.", margin_x, cursor_y, font="F1", size=10, color=PDF_THEME["muted"])
            cursor_y -= 24
            return

        for index, record in enumerate(records, start=1):
            detail_lines = []
            for key, value in ordered_record_items(record):
                detail_lines.extend(
                    wrap_pdf_text_for_width(report_line(key, value), 9.5, content_width - 28)
                )

            block_height = 28 + (len(detail_lines) * 12) + 14
            ensure_space(block_height + 10)
            block_bottom = cursor_y - block_height
            draw_rect(margin_x, block_bottom, content_width, block_height, fill="#ffffff", stroke=PDF_THEME["line"])
            draw_rect(margin_x, block_bottom, 5, block_height, fill=accent_color)
            draw_text(f"Record {index}", margin_x + 16, cursor_y - 17, font="F2", size=10, color=PDF_THEME["ink"])

            line_y = cursor_y - 31
            for line in detail_lines:
                draw_text(line, margin_x + 16, line_y, font="F1", size=9.5, color=PDF_THEME["ink"])
                line_y -= 12
            cursor_y = block_bottom - 12

    start_page()
    draw_page_header(compact=False)
    draw_summary_cards(payload["summary"])
    draw_list_section(
        "Top Attacking IPs",
        payload["attackers"],
        PDF_THEME["blue_text"],
        "No attacker data available.",
        lambda item: f"{item.get('label', '-')} ({item.get('count', 0)})",
    )
    draw_list_section(
        "Most Frequent Signatures",
        payload["signatures"],
        PDF_THEME["purple_text"],
        "No signature data available.",
        lambda item: f"{item.get('label', '-')} ({item.get('count', 0)})",
    )
    draw_list_section(
        "Recent Activity Feed",
        payload["activity_feed"],
        PDF_THEME["gray_text"],
        "No recent activity available.",
        lambda item: f"{item.get('time', '-')} | {item.get('title', '-')} | {item.get('detail', '-')}",
    )

    if "suricata" in payload["filters"]["report_keys"]:
        draw_record_section("Suricata Alerts", payload["reports"]["suricata_alerts"], PDF_THEME["blue_text"])
    if "redirected" in payload["filters"]["report_keys"]:
        draw_record_section("Redirected IPs", payload["reports"]["redirected_ips"], PDF_THEME["amber_text"])
    if "blocked" in payload["filters"]["report_keys"]:
        draw_record_section("Blocked IPs", payload["reports"]["blocked_ips"], PDF_THEME["red_text"])
    if "cowrie" in payload["filters"]["report_keys"]:
        draw_record_section("Cowrie Logs", payload["reports"]["cowrie_logs"], PDF_THEME["orange_text"])

    return pages


def build_pdf_bytes(pages, title="Dashboard Report"):
    page_height = 792
    objects = {}
    catalog_id = 1
    pages_id = 2
    font_regular_id = 3
    font_bold_id = 4
    next_id = 5
    page_ids = []

    objects[catalog_id] = f"<< /Type /Catalog /Pages {pages_id} 0 R >>".encode("latin-1")
    objects[font_regular_id] = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"
    objects[font_bold_id] = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>"

    for page_commands in pages or [[]]:
        content_id = next_id
        page_id = next_id + 1
        next_id += 2
        page_ids.append(page_id)

        content_stream = "\n".join(page_commands).encode("latin-1")
        objects[content_id] = (
            f"<< /Length {len(content_stream)} >>\nstream\n".encode("latin-1")
            + content_stream
            + b"\nendstream"
        )
        objects[page_id] = (
            f"<< /Type /Page /Parent {pages_id} 0 R /MediaBox [0 0 612 {page_height}] "
            f"/Resources << /Font << /F1 {font_regular_id} 0 R /F2 {font_bold_id} 0 R >> >> "
            f"/Contents {content_id} 0 R >>"
        ).encode("latin-1")

    kids = " ".join(f"{page_id} 0 R" for page_id in page_ids)
    objects[pages_id] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>".encode("latin-1")

    max_id = max(objects)
    buffer = io.BytesIO()
    buffer.write(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0] * (max_id + 1)

    for object_id in range(1, max_id + 1):
        offsets[object_id] = buffer.tell()
        buffer.write(f"{object_id} 0 obj\n".encode("latin-1"))
        buffer.write(objects[object_id])
        buffer.write(b"\nendobj\n")

    xref_offset = buffer.tell()
    buffer.write(f"xref\n0 {max_id + 1}\n".encode("latin-1"))
    buffer.write(b"0000000000 65535 f \n")

    for object_id in range(1, max_id + 1):
        buffer.write(f"{offsets[object_id]:010d} 00000 n \n".encode("latin-1"))

    buffer.write(
        f"trailer\n<< /Size {max_id + 1} /Root {catalog_id} 0 R >>\nstartxref\n{xref_offset}\n%%EOF".encode("latin-1")
    )
    return buffer.getvalue()


def pdf_download(filename, title, export_options=None):
    response = Response(
        build_pdf_bytes(build_dashboard_pdf_pages(title, export_options=export_options), title=title),
        mimetype="application/pdf",
    )
    response.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
    return response


# Main Flask routes for login, dashboard rendering, and the lookup API.
@app.route("/login", methods=["GET", "POST"])
def login():
    error_message = ""
    entered_username = ""

    if request.method == "POST":
        entered_username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if entered_username == DASHBOARD_USERNAME and password == DASHBOARD_PASSWORD:
            session.clear()
            session["authenticated"] = True
            session["username"] = entered_username
            return redirect(url_for("dashboard"))
        error_message = "Invalid username or password."

    return render_template(
        "auth/login.html",
        error_message=error_message,
        entered_username=entered_username,
    )


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
def home():
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    dashboard_data = build_dashboard_data(report_limit=12)
    summary = dashboard_data["summary"]
    db_status = dashboard_data["db_status"]

    return render_template(
        "dashboard/dashboard.html",
        current_username=session.get("username", DASHBOARD_USERNAME),
        dashboard_data=dashboard_data,
        db_status=db_status,
        total_alerts=summary["total_alerts"],
        total_redirected=summary["total_redirected"],
        total_blocked=summary["total_blocked"],
        total_cowrie=summary["total_cowrie"],
        overall_events=summary["overall_events"],
        latest_alerts=dashboard_data["latest_alerts"],
        latest_cowrie=dashboard_data["latest_cowrie"],
        redirected=dashboard_data["redirected"],
        blocked=dashboard_data["blocked"],
        attackers=dashboard_data["attackers"],
        signatures=dashboard_data["signatures"],
        timeline=dashboard_data["timeline"],
        activity_feed=dashboard_data["activity_feed"],
        cowrie_diagnostics=dashboard_data["cowrie_diagnostics"],
    )


@app.route("/api/virustotal/ip")
@login_required
def virustotal_ip_lookup():
    requested_ip = request.args.get("ip", "")

    try:
        details, cached = fetch_virustotal_ip_details(requested_ip)
    except VirusTotalLookupError as error:
        error_text = str(error)
        error_type = "lookup_error"
        if "public IP addresses" in error_text:
            error_type = "non_public_ip"
        elif error_text == "Invalid IP address.":
            error_type = "invalid_ip"
        elif "name resolution" in error_text.lower() or "temporary failure" in error_text.lower():
            error_type = "dns_error"

        return (
            jsonify(
                {
                    "ok": False,
                    "error": error_text,
                    "error_type": error_type,
                    "ip": text_or_dash(requested_ip),
                }
            ),
            error.status_code,
        )


# Export routes let the current filtered view be downloaded in different formats.
@app.route("/export/summary.csv")
@login_required
def export_summary_csv():
    export_options = export_options_from_request()
    filename = f"dashboard-summary-{export_timestamp()}.csv"
    fieldnames = [
        "Report Title",
        "Generated At (UTC)",
        "Total Alerts",
        "Total Redirected",
        "Total Blocked",
        "Total Cowrie",
        "Overall Events",
    ]
    return csv_download(filename, fieldnames, build_summary_csv_rows(export_options=export_options))


@app.route("/export/dashboard.csv")
@login_required
def export_dashboard_csv():
    export_options = export_options_from_request()
    filename = f"dashboard-report-{export_timestamp()}.csv"
    return csv_download(filename, FULL_DASHBOARD_CSV_FIELDS, build_dashboard_csv_rows(export_options=export_options))


@app.route("/export/dashboard.json")
@login_required
def export_dashboard_json():
    export_options = export_options_from_request()
    filename = f"dashboard-report-{export_timestamp()}.json"
    return json_download(filename, build_json_export_payload(export_options=export_options))


@app.route("/export/dashboard.pdf")
@login_required
def export_dashboard_pdf():
    export_options = export_options_from_request()
    filename = f"dashboard-report-{export_timestamp()}.pdf"
    return pdf_download(
        filename,
        "Hybrid Network Deception System Report",
        export_options=export_options,
    )


if __name__ == "__main__":
    # Run on all interfaces so the dashboard can be viewed
    # locally on Ubuntu or from another VM such as Kali.
    app.run(host="0.0.0.0", port=5000, debug=False)

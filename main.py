#!/usr/bin/env python3
import re
import time
import json
import requests
import datetime
import sys
import os  # --- New import for system commands ---
from collections import deque, defaultdict

# --- UI Enhancement Imports ---
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TimeElapsedColumn
from rich.panel import Panel
from rich.text import Text
from rich.live import Live

# --- Global Objects for UI ---
console = Console()

# --- New function to set the terminal window title ---
def set_window_title(title):
    """Sets the title of the terminal window."""
    if sys.platform == 'win32':
        # For Windows
        os.system(f'title {title}')
    else:
        # For macOS, Linux, and other POSIX systems
        sys.stdout.write(f'\x1b]2;{title}\x07')
        sys.stdout.flush()

# --- Function to load API key from config.txt ---
def load_api_key(config_file="config.txt"):
    """Loads the API key from a configuration file."""
    try:
        with open(config_file, "r") as f:
            for line in f:
                line = line.strip()
                if line.startswith("API_KEY="):
                    key = line.split("=", 1)[1].strip()
                    if key:
                        return key
                    else:
                        console.print(f"[bold red]ERROR: 'API_KEY' is present in '{config_file}' but is empty.[/bold red]")
                        sys.exit(1)
    except FileNotFoundError:
        console.print(f"[bold red]ERROR: Configuration file '{config_file}' not found.[/bold red]")
        console.print("[bold yellow]Please create it and add your API key in the format: API_KEY=your_key_here[/bold yellow]")
        sys.exit(1)
    
    console.print(f"[bold red]ERROR: 'API_KEY=' not found in '{config_file}'.[/bold red]")
    console.print("[bold yellow]Please ensure the file contains a line with the format: API_KEY=your_key_here[/bold yellow]")
    sys.exit(1)

# --- Function to verify API key validity ---
def check_api_key_validity():
    """Checks if the API key is valid by making a test call to the API status endpoint."""
    console.print("\nVerifying API key...")
    try:
        response = requests.get(SNUSBASE_API + "data/status", headers=HEADERS, timeout=15)
        if response.status_code == 200:
            console.print("[green]✓ API key is valid.[/green]\n")
            return
        elif response.status_code in [401, 403]:
            console.print("[bold red]ERROR: API key is invalid or unauthorized.[/bold red]")
            console.print("[yellow]Please check your 'config.txt' file and ensure the key is correct.[/yellow]")
            input("\nPress Enter to exit...")
            sys.exit(1)
        else:
            console.print(f"[bold red]ERROR: Failed to verify API key. The API returned status code: {response.status_code}[/bold red]")
            input("\nPress Enter to exit...")
            sys.exit(1)
    except requests.RequestException as e:
        console.print("[bold red]ERROR: A network error occurred while verifying the API key.[/bold red]")
        console.print(f"[red]Details: {e}[/red]")
        input("\nPress Enter to exit...")
        sys.exit(1)

def type_print(text: str, style: str = "bold blue"):
    """Creates a typing effect for the given text."""
    display_text = Text("", style=style)
    panel = Panel(display_text, border_style="dim blue", title="STATUS")

    with Live(panel, console=console, refresh_per_second=30, transient=True) as live:
        for char in text:
            display_text.append(char)
            time.sleep(0.03)

    final_panel = Panel(f"[{style}]{text}", border_style="dim blue", title="STATUS")
    console.print(final_panel)
    time.sleep(0.5)

# --- Configuration and Globals ---
SNUSBASE_API = "https://api.snusbase.com/"
SNUSBASE_KEY = load_api_key() 
HEADERS = {"Auth": SNUSBASE_KEY, "Content-Type": "application/json"}
# ... (The rest of the script is exactly the same) ...
# --- Constants ---
MAX_LOOKUPS = None
MAX_DEPTH = None
MAX_BATCH_SIZE = 12
NAME_BATCH_SKIP = 15
SLEEP_ON_429 = 0.2
REQUEST_TIMEOUT = 20

HASH_LOG = "hash_lookup_raw.log"
DATA_LOG = "data_search_raw.log"

SEEN_HASHES = set()

hash_regex = re.compile(r'^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$')

def send_request(path, body=None, timeout=REQUEST_TIMEOUT):
    url = SNUSBASE_API + path
    method = "POST" if body else "GET"
    for attempt in range(6):
        try:
            r = requests.request(method, url, headers=HEADERS, json=body, timeout=timeout)
        except requests.RequestException:
            time.sleep(min(5, SLEEP_ON_429 * (2 ** attempt)))
            continue
        if r.status_code == 200:
            try: return r.json(), r.headers
            except Exception: return {}, r.headers
        if r.status_code == 429:
            wait = min(60, SLEEP_ON_429 * (2 ** attempt))
            time.sleep(wait)
            continue
        if 500 <= r.status_code < 600:
            time.sleep(min(10, SLEEP_ON_429 * (2 ** attempt)))
            continue
        if r.status_code in [401, 403]:
             console.print("[bold red]ERROR: Authentication failed during a search. Your API key may have expired or been revoked.[/bold red]")
             return {"error": "Authentication failed"}, r.headers
        try: return r.json(), r.headers
        except Exception: return {"error": f"status {r.status_code}", "text": r.text}, r.headers
    raise RuntimeError("Failed after retries")

def extract_records(snus_response):
    records = []
    if not isinstance(snus_response, dict): return records
    results = snus_response.get("results", {})
    for table, rows in results.items():
        if not isinstance(rows, list) and isinstance(rows, dict):
            for k, v in rows.items():
                if isinstance(v, list):
                    rows = v
                    break
        if isinstance(rows, list):
            for row in rows:
                if isinstance(row, dict): records.append(row)
    return records

def sanitize_hash(h):
    if not h: return None
    hh = str(h).strip()
    hh = re.sub(r'^[\{\$][A-Za-z0-9_\-]+\$|^\{[A-Za-z0-9_\-]+\}', '', hh)
    hh = hh.strip()
    if hash_regex.match(hh): return hh.lower()
    return None

def hash_lookup(hashes):
    body = {"terms": hashes, "types": ["hash"]}
    resp_json, _ = send_request("tools/hash-lookup", body=body)
    records = []
    results = resp_json.get("results", {})
    for dataset, items in results.items():
        for item in items: records.append(item)
    return records

def normalize_identifiers(record):
    out = {"emails": set(), "usernames": set(), "ips": set(), "passwords": set(), "hashes": set(), "salts": set(), "name": None}
    for k, v in record.items():
        if not v: continue
        k_low = k.lower()
        if k_low.startswith("email"): out["emails"].add(str(v).lower())
        elif k_low in ("username", "user"): out["usernames"].add(str(v))
        elif k_low in ("lastip", "regip", "ip", "host"): out["ips"].add(str(v))
        elif k_low == "password": out["passwords"].add(str(v))
        elif k_low == "hash": out["hashes"].add(str(v).strip())
        elif k_low == "salt": out["salts"].add(str(v).strip())
        elif k_low in ("other", "unparsed") and "@" in str(v): out["emails"].add(str(v).lower())
        elif k_low in ("name", "fullname", "full_name", "first_name", "last_name"):
            if isinstance(v, str):
                if out["name"]: out["name"] = out["name"] + " " + v
                else: out["name"] = v
    if out["name"]: out["name"] = out["name"].strip()
    return out

def tokens_from_name(name):
    if not name: return []
    return [t.strip().lower() for t in name.replace(',', ' ').split() if len(t.strip()) >= 2]

def matches_any_token(s, tokens):
    s_low = (s or "").lower()
    for t in tokens:
        if t and t in s_low: return True
    return False

def derive_keyword(seed_email):
    local = seed_email.split('@')[0]
    for sep in ('.', '_', '-'): local = local.replace(sep, ' ')
    parts = [p for p in local.split() if p]
    if parts and len(parts) > 1: candidate = parts[-1]
    elif parts:
        candidate = parts[-1]
        if len(candidate) > 4: candidate = candidate[-4:]
    else: candidate = local[-4:] if len(local) >= 4 else local
    return ''.join(ch for ch in candidate.lower() if ch.isalnum())

def looks_like_password_simple(pw, owner_email):
    s = str(pw).strip()
    if not s or "@" in s or any(ch.isspace() for ch in s) or s.lower() == owner_email.lower(): return False
    if len(s) < 4 or len(s) > 128: return False
    if s.isalpha() and len(s) < 6: return False
    return True

def crawl(seed_email, progress, task_id, keyword=None, max_batch_size=MAX_BATCH_SIZE):
    if keyword is None: keyword = derive_keyword(seed_email)
    keyword = (keyword or "").lower()
    queue = deque([(seed_email.lower(), 0, "email", seed_email.lower(), False)])
    seen_terms = {seed_email.lower()}
    lookups_done = 0
    aggregated = defaultdict(lambda: {"passwords": set(), "usernames": set(), "related_emails": set()})
    
    while queue and (MAX_LOOKUPS is None or lookups_done < MAX_LOOKUPS):
        term, depth, ttype, owner_email, is_name_lookup = queue.popleft()
        progress.update(task_id, description=f"Querying [bold cyan]{term}[/]...")
        if MAX_DEPTH is not None and depth > MAX_DEPTH: continue
        types = ["name", "email", "username", "lastip", "password", "hash"] if is_name_lookup or ttype == "name" else ["email", "username", "lastip", "password", "hash"]
        wildcard = is_name_lookup or ttype == "name"
        body = {"terms": [term], "types": types, "wildcard": wildcard}
        resp_json, _ = send_request("data/search", body=body)
        if resp_json.get("error"):
             break
        lookups_done += 1
        records = extract_records(resp_json)
        if (is_name_lookup and len(records) > NAME_BATCH_SKIP) or (not is_name_lookup and len(records) > max_batch_size):
            continue
        for rec in records:
            norm = normalize_identifiers(rec)
            rec_has_keyword_email = any(keyword in e.lower() for e in norm["emails"])
            rec_has_keyword_user = any(keyword in u.lower() for u in norm["usernames"])
            rec_relevant = is_name_lookup or rec_has_keyword_email or rec_has_keyword_user
            for pw in norm["passwords"]:
                pw_str = str(pw)
                if len(pw_str) in (32, 40, 64):
                    for hrec in hash_lookup([pw_str]):
                        if hrec.get("password") and hrec["password"] != "unknown":
                            aggregated[owner_email]["passwords"].add(hrec["password"])
                            console.print(f"✨ Cracked Hash -> [bold green]{hrec['password']}[/]")
                else: aggregated[owner_email]["passwords"].add(pw_str)
            for raw_hash in norm["hashes"]:
                sanitized = sanitize_hash(raw_hash)
                if not sanitized: continue
                for hrec in hash_lookup([sanitized]):
                    if "password" in hrec and hrec["password"] and hrec["password"] not in aggregated[owner_email]["passwords"]:
                        aggregated[owner_email]["passwords"].add(hrec["password"])
                        console.print(f"✨ Cracked Hash -> [bold green]{hrec['password']}[/]")
            if is_name_lookup:
                for e in norm["emails"]:
                    if e != owner_email and e not in seen_terms:
                        seen_terms.add(e); queue.append((e, depth+1, "email", owner_email, False))
                for u in norm["usernames"]:
                    if matches_any_token(u, tokens_from_name(norm.get("name"))) or (keyword and keyword in u.lower()):
                        aggregated[owner_email]["usernames"].add(u)
            else:
                if rec_relevant:
                    for e in norm["emails"]:
                        if e != owner_email and keyword and keyword in e.lower() and e not in seen_terms:
                            seen_terms.add(e); queue.append((e, depth+1, "email", owner_email, False))
                    for u in norm["usernames"]:
                        if keyword and keyword in u.lower(): aggregated[owner_email]["usernames"].add(u)
                else:
                    for e in norm["emails"]:
                        if e != owner_email and keyword and keyword in e.lower() and e not in seen_terms:
                            seen_terms.add(e); queue.append((e, depth+1, "email", owner_email, False))
            for ip in norm["ips"]:
                if ip not in seen_terms: seen_terms.add(ip); queue.append((ip, depth+1, "lastip", owner_email, False))
            if norm.get("name") and norm["name"] not in seen_terms:
                seen_terms.add(norm["name"]); queue.append((norm["name"], depth+1, "name", owner_email, True))
        time.sleep(SLEEP_ON_429)
    return aggregated

def save_outputs(aggregated, out_prefix="results"):
    serial = {k: {ik: sorted(list(iv)) for ik, iv in v.items()} for k, v in aggregated.items()}
    with open(out_prefix + ".json", "w", encoding="utf-8", newline="\n") as fh:
        json.dump(serial, fh, indent=2)
    with open(out_prefix + ".txt", "w", encoding="utf-8", newline="\n") as fh:
        for email, data in aggregated.items():
            for pw in sorted(data["passwords"]):
                if looks_like_password_simple(pw, email):
                    fh.write(f"{email}:{pw}\n")

if __name__ == "__main__":
    # --- Set the custom window title ---
    set_window_title("SnusScrape")

    console.clear()
    type_print("S n u s S c r a p e")
    check_api_key_validity()
    
    try:
        seeds = [line.strip() for line in open("emails.txt", "r", encoding="utf-8") if line.strip()]
        console.print(f"\n[green]✓ Loaded {len(seeds)} seed emails.[/green]\n")
    except FileNotFoundError:
        console.print("[bold red]ERROR: `emails.txt` not found. Please create it and add one email per line.[/bold red]")
        input("\nPress Enter to exit...")
        sys.exit(1)
        
    all_results = defaultdict(lambda: {"passwords": set(), "usernames": set(), "related_emails": set()})
    
    progress = Progress(
        TextColumn("    "),
        SpinnerColumn('line', style="bold blue"),
        BarColumn(
            bar_width=40,
            style="blue",
            complete_style="bold blue",
            finished_style="bold green",
        ),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        TextColumn("•"),
        TimeElapsedColumn(),
        TextColumn("•"),
        TextColumn("[bold blue]{task.description}"),
        console=console,
    )
    
    with progress:
        overall_task = progress.add_task("Overall Progress", total=len(seeds))
        for i, seed in enumerate(seeds):
            progress.update(overall_task, description=f"Processing seed {i+1}/{len(seeds)}: [bold cyan]{seed}[/]")
            res = crawl(seed, progress, overall_task)
            for k, v in res.items():
                all_results[k]["passwords"].update(v["passwords"])
                all_results[k]["usernames"].update(v["usernames"])
                all_results[k]["related_emails"].update(v["related_emails"])
            progress.advance(overall_task)
        progress.update(overall_task, description="[bold green]✨ All seeds processed! ✨[/]")
        
    save_outputs(all_results)
    
    total_passwords = sum(len(d["passwords"]) for d in all_results.values())
    summary_text = f"""
    [bold green]Scan Complete![/]

    • Found [bold blue]{len(all_results)}[/] accounts with data.
    • Discovered [bold blue]{total_passwords}[/] potential passwords.
    
    Results saved to [cyan]results.json[/] and [cyan]results.txt[/]
    """
    console.print(Panel(summary_text.strip(), title="[bold blue]Summary[/]", border_style="blue", expand=False))

    input("\nPress Enter to exit...")

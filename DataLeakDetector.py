import os
import requests
import re
import tkinter as tk
from tkinter import scrolledtext
import threading
import concurrent.futures
from googlesearch import search
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry


session = requests.Session()
retries = Retry(total=3, backoff_factor=1, status_forcelist=[429, 500, 502, 503, 504])
session.mount("https://", HTTPAdapter(max_retries=retries))
session.mount("http://", HTTPAdapter(max_retries=retries))


GITHUB_TOKEN = os.getenv("GITHUB_TOKEN")


def find_sensitive_data(text):
    patterns = {
        "email": r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}",
        "password": r"(?i)(?:password|pass|pwd)\s*[:=]\s*['\"]?([^\s'\"`=]{6,})",
        "api_key": r"(?i)(?:api[-_]?key|apikey|secret|token)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{16,})",
        "phone": r"(\+?\d{1,3}[-.\s]?)?\(?\d{2,4}\)?[-.\s]?\d{3,4}[-.\s]?\d{4}",
        "credit_card": r"\b(?:\d[ -]*?){13,16}\b"
    }

    findings = {}
    for key, pattern in patterns.items():
        matches = re.findall(pattern, text)
        if matches:
            findings[key] = matches
    return findings
def luhn_checksum(card_number: str) -> bool:
    card_number = re.sub(r'[^0-9]', '', card_number)
    if not card_number.isdigit() or len(card_number) < 13:
        return False
    digits = [int(d) for d in card_number]
    checksum = 0
    dbl = False
    for d in digits[::-1]:
        if dbl:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
        dbl = not dbl
    return checksum % 10 == 0

def filter_sensitive_data(sensitive_data):
    filtered = {}
    for key, matches in sensitive_data.items():
        if key == "password":
            filtered[key] = [m for m in matches if isinstance(m, str) and len(m) >= 6]
        elif key == "phone":
            filtered[key] = [m for m in matches if len(re.sub(r'\D', '', m)) >= 10]
        elif key == "credit_card":
            filtered[key] = [num for num in matches if luhn_checksum(num)]
        else:
            filtered[key] = matches
    return {k: v for k, v in filtered.items() if v}

def get_all_files(contents_url, headers, depth=0, max_depth=5):
    if depth > max_depth:
        return []
    files = []
    try:
        resp = session.get(contents_url, headers=headers, timeout=10)
        if resp.status_code != 200:
            return files
        items = resp.json()
        for item in items:
            if item.get("type") == "file" and item.get("download_url"):
                files.append(item["download_url"])
            elif item.get("type") == "dir" and item.get("url"):
                files += get_all_files(item["url"], headers, depth+1, max_depth=max_depth)
    except Exception:
        pass
    return files

def scan_github(keyword, per_page=3):
    headers = {"Accept": "application/vnd.github.v3+json"}
    if GITHUB_TOKEN:
        headers["Authorization"] = f"token {GITHUB_TOKEN}"
    search_url = f"https://api.github.com/search/repositories?q={keyword}&per_page={per_page}"
    try:
        response = session.get(search_url, headers=headers, timeout=10)
        if response.status_code != 200:
            return []
    except Exception:
        return []

    leaks = []
    for item in response.json().get("items", []):
        owner = item["owner"]["login"]
        repo = item["name"]
        contents_url = f"https://api.github.com/repos/{owner}/{repo}/contents"
        files = get_all_files(contents_url, headers)[:10]
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as exec:
            futures = [exec.submit(scan_file, f, f"https://github.com/{owner}/{repo}") for f in files]
            for f in concurrent.futures.as_completed(futures):
                try:
                    result = f.result()
                    if result:
                        leaks.append(result)
                except Exception:
                    continue
    return leaks

def scan_gitlab(keyword):
    base_url = "https://gitlab.com"
    search_url = f"{base_url}/api/v4/search?scope=projects&search={keyword}"
    try:
        response = session.get(search_url, timeout=10)
        if response.status_code != 200:
            return []
    except Exception:
        return []

    leaks = []
    for project in response.json()[:3]:
        pid = project.get("id")
        repo_url = f"{base_url}/{project.get('path_with_namespace')}"
        tree_url = f"{base_url}/api/v4/projects/{pid}/repository/tree?recursive=true&per_page=50"
        try:
            files_resp = session.get(tree_url, timeout=10)
            if files_resp.status_code != 200:
                continue
            for file in files_resp.json()[:10]:
                if file.get("type") == "blob" and any(file.get("path","").endswith(ext) for ext in [".env", ".json", ".txt", ".py"]):
                    raw_url = f"{repo_url}/-/raw/master/{file['path']}"
                    leak = scan_file(raw_url, repo_url)
                    if leak:
                        leaks.append(leak)
        except Exception:
            continue
    return leaks

def google_dork_search(keyword, num_results=5):
    query = f'"{keyword}" filetype:env OR filetype:txt OR filetype:log'
    leaks = []
    for url in search(query, num_results=num_results):
        try:
            content = session.get(url, timeout=5).text
            sensitive = filter_sensitive_data(find_sensitive_data(content))
            if sensitive:
                leaks.append({"url": url, "file": url, "secrets": sensitive})
        except Exception:
            continue
    return leaks

def scan_file(url, repo_url=None):
    try:
        head = session.head(url, timeout=5)
        content_length = int(head.headers.get("Content-Length", 0))
        if content_length and content_length > 500_000:
            return None
        content = session.get(url, timeout=10).text
        filtered = filter_sensitive_data(find_sensitive_data(content))
        if filtered:
            return {"repository": repo_url or url, "file": url, "secrets": filtered}
    except Exception:
        return None


def display_leaks(leaks, source):
    for i, leak in enumerate(leaks, 1):
        output.insert(tk.END, f"\n{'='*60}\n")
        output.insert(tk.END, f"{source} Leak {i}:\n")
        output.insert(tk.END, f"Repository/URL: {leak.get('repository', leak.get('url'))}\n")
        output.insert(tk.END, f"File: {leak.get('file', 'N/A')}\n")
        for secret_type, secrets in leak.get('secrets', {}).items():
            output.insert(tk.END, f"  {secret_type}:\n")
            for secret in secrets:
                output.insert(tk.END, f"    {secret}\n")
        output.insert(tk.END, f"{'='*60}\n")

def scan_task():
    keyword = entry.get().strip()
    if not keyword:
        loading_label.config(text="Enter a valid keyword.")
        return
    loading_label.config(text="Scanning... ✈️")
    scan_btn.config(state=tk.DISABLED)   
    output.delete(1.0, tk.END)
    output.insert(tk.END, f"Starting scan for: {keyword}\n")   

    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as exec:
        f_github = exec.submit(scan_github, keyword)
        f_gitlab = exec.submit(scan_gitlab, keyword)
        f_google = exec.submit(google_dork_search, keyword)

        github_leaks = f_github.result()
        gitlab_leaks = f_gitlab.result()
        google_leaks = f_google.result()

    def update_ui():
        output.config(state=tk.NORMAL)
        if not any([github_leaks, gitlab_leaks, google_leaks]):
            output.insert(tk.END, "✅ No leaks found.\n")
        else:
            if github_leaks:
                display_leaks(github_leaks, "GitHub")
            if gitlab_leaks:
                display_leaks(gitlab_leaks, "GitLab")
            if google_leaks:
                display_leaks(google_leaks, "Google")
                
        loading_label.config(text="Scan complete ✅")
        scan_btn.config(state=tk.NORMAL)

    root.after(0, update_ui)

def run_scan():
    threading.Thread(target=scan_task, daemon=True).start()

if __name__ == "__main__":
    root = tk.Tk()
    root.title("Data Leak Detector")
    root.geometry("900x600")
    root.configure(bg="#F5F5F5")
    try: 
        icon = tk.PhotoImage(file=r"C:\Users\pc\OneDrive\Desktop\stage\.venv\icon.png") 
        root.iconphoto(False, icon) 
    except Exception as e: print("Warning: Could not load icon:", e)

    tk.Label(root, text="Keyword:", font=("Arial", 12), bg="#f5f5f5").pack(pady=(10, 0))
    entry = tk.Entry(root, width=50, font=("Arial", 12))
    entry.pack()

    scan_btn = tk.Button(root, text="Scan", command=run_scan, bg="#71B8FF", fg="white", font=("Arial", 12, "bold"))
    scan_btn.pack(pady=10)

    loading_label = tk.Label(root, text="", font=("Arial", 12), bg="#F5F5F5", fg="#388E3C")
    loading_label.pack()

    output = scrolledtext.ScrolledText(root, width=100, height=25, font=("Consolas", 10), bg="#E3F2FD")
    output.pack(padx=10, pady=10)
    output.config(state=tk.DISABLED)

    root.mainloop()

import copy
import csv
import json
import os
import queue
import re
import shutil
import socket
import statistics
import subprocess
import tempfile
import threading
import time
import tkinter as tk
import uuid
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from urllib.parse import parse_qs, unquote, urlsplit

DEFAULT_URL = "https://speed.cloudflare.com/__down?bytes=2097152"
DOMAIN_FILE = Path(__file__).with_name("domains.csv")
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


class Cancelled(Exception):
    pass


def normalize_domain(value):
    name = value.strip().rstrip(".").encode("idna").decode("ascii").lower()
    labels = name.split(".")
    valid_label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    if len(name) > 253 or len(labels) < 2 or not all(re.fullmatch(valid_label, part) for part in labels):
        raise ValueError("نام دامنهٔ SNI معتبر نیست.")
    return name


def candidate_domains(baseline, path=DOMAIN_FILE):
    with path.open(encoding="utf-8", newline="") as file:
        catalog = {normalize_domain(row["domain"]): int(row["rank"]) for row in csv.DictReader(file)}
    return {baseline: catalog.get(baseline), **{name: rank for name, rank in catalog.items() if name != baseline}}


def parse_share_link(uri):
    link = urlsplit(uri)
    query = parse_qs(link.query, keep_blank_values=True)

    def option(key, default=""):
        values = query.get(key, [default])
        if len(values) != 1:
            raise ValueError(f"گزینهٔ {key} در لینک تکرار شده.")
        return values[0]

    if link.scheme != "vless" or option("security") != "reality" or not link.hostname or not link.port:
        raise ValueError("یک لینک کامل VLESS Reality وارد کن.")
    if option("type", "tcp") not in {"tcp", "raw"} or option("headerType", "none") != "none":
        raise ValueError("برای انتقال غیر از TCP ساده، فایل JSON کلاینت Xray را انتخاب کن.")
    allowed = {"encryption", "security", "sni", "fp", "pbk", "sid", "spx", "type", "headerType", "flow"}
    if set(query) - allowed:
        raise ValueError("این لینک گزینه‌های بیشتری دارد. فایل JSON کلاینت Xray را انتخاب کن.")
    try:
        user_id = str(uuid.UUID(unquote(link.username or "")))
    except ValueError:
        raise ValueError("شناسهٔ کاربر VLESS معتبر نیست.") from None
    if not option("pbk"):
        raise ValueError("کلید عمومی Reality در لینک وجود ندارد.")
    return {
        "protocol": "vless",
        "settings": {"vnext": [{
            "address": link.hostname,
            "port": link.port,
            "users": [{"id": user_id, "encryption": option("encryption", "none"), "flow": option("flow")}],
        }]},
        "streamSettings": {
            "network": "tcp",
            "security": "reality",
            "realitySettings": {
                "serverName": normalize_domain(option("sni")),
                "fingerprint": option("fp", "chrome"),
                "publicKey": option("pbk"),
                "shortId": option("sid"),
                "spiderX": option("spx"),
            },
        },
    }


def load_outbound(value):
    source = value.strip()
    if source.startswith("vless://"):
        return parse_share_link(source)
    raw = json.loads(Path(source).read_text(encoding="utf-8-sig"))
    outbound = raw["outbounds"][0] if "outbounds" in raw else raw
    stream = outbound.get("streamSettings", {})
    if outbound.get("protocol") != "vless" or stream.get("security") != "reality":
        raise ValueError("خروجی اول فایل باید از نوع VLESS Reality باشد.")
    if outbound.get("proxySettings") or stream.get("sockopt", {}).get("dialerProxy"):
        raise ValueError("خروجی کانفیگ باید مستقل باشد.")
    normalize_domain(stream["realitySettings"]["serverName"])
    return outbound


def raise_if_stopped(stop):
    if stop.is_set():
        raise Cancelled


def local_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def xray_config(outbound, domain, port):
    selected = copy.deepcopy(outbound)
    selected["streamSettings"]["realitySettings"]["serverName"] = domain
    return {
        "log": {"loglevel": "none"},
        "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks",
                      "settings": {"auth": "noauth", "udp": False}}],
        "outbounds": [selected],
    }


def wait_for_proxy(process, port, stop):
    deadline = time.monotonic() + 4
    while time.monotonic() < deadline and process.poll() is None:
        raise_if_stopped(stop)
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.15):
                return
        except OSError:
            stop.wait(0.08)
    raise RuntimeError("Xray اجرا نشد. سازگاری کانفیگ با نسخهٔ Xray و فایل‌های جانبی آن را بررسی کن.")


def download(curl, proxy_port, url, seconds, stop):
    arguments = [curl, "-q", "--silent", "--show-error", "--noproxy", "",
                 "--proxy", f"socks5h://127.0.0.1:{proxy_port}", "--connect-timeout",
                 str(min(4, seconds)), "--max-time", str(seconds), "--output", os.devnull,
                 "--write-out", "%{http_code} %{size_download} %{speed_download}", url]
    with subprocess.Popen(arguments, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          text=True, creationflags=NO_WINDOW) as process:
        try:
            while True:
                raise_if_stopped(stop)
                try:
                    output, _ = process.communicate(timeout=0.2)
                except subprocess.TimeoutExpired:
                    continue
                break
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate()

    values = output.split()
    if len(values) == 3 and values[0] in {"200", "206"} and process.returncode in {0, 28}:
        size, speed = map(float, values[1:])
        if size >= 128 * 1024 and speed > 0:
            return speed * 8 / 1_000_000, ""
        return None, "حجم نمونه کمتر از ۱۲۸ KiB"
    return None, f"HTTP {values[0] if values else '—'} • curl {process.returncode}"


def measure(curl, xray, outbound, domain, url, seconds, stop, path):
    port = local_port()
    path.write_text(json.dumps(xray_config(outbound, domain, port)), encoding="utf-8")
    with subprocess.Popen([xray, "run", "-config", str(path)], cwd=str(Path(xray).parent),
                          stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, creationflags=NO_WINDOW) as process:
        try:
            wait_for_proxy(process, port, stop)
            return download(curl, port, url, seconds, stop)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()


def benchmark(curl, xray, outbound, catalog, url, seconds, rounds, stop, events):
    names = list(catalog)
    samples = {name: [] for name in names}
    with tempfile.TemporaryDirectory(prefix="sni-tester-") as directory:
        path = Path(directory) / "client.json"
        for index in range(rounds):
            offset = index * len(names) // rounds
            for domain in names[offset:] + names[:offset]:
                raise_if_stopped(stop)
                events.put(("testing", domain, index + 1))
                speed, detail = measure(curl, xray, outbound, domain, url, seconds, stop, path)
                if speed is not None:
                    samples[domain].append(speed)
                median = statistics.median(samples[domain]) if samples[domain] else None
                events.put(("sample", domain, index + 1, speed, detail, len(samples[domain]), median))


def application():
    root = tk.Tk()
    root.title("SNI Tester | VLESS Reality")
    root.geometry("1000x660")
    root.minsize(800, 560)
    style = ttk.Style(root)
    style.configure("Treeview", rowheight=27)
    frame = ttk.Frame(root, padding=16)
    frame.pack(fill="both", expand=True)
    frame.columnconfigure(0, weight=1)
    frame.rowconfigure(7, weight=1)
    events = queue.Queue()
    stop = threading.Event()
    fields = {}
    successes = {}
    active = False
    closing = False
    total = 0
    completed = 0

    def add_field(row, key, label, initial="", secret=False, filetypes=None):
        value = tk.StringVar(value=initial)
        fields[key] = value
        entry = ttk.Entry(frame, textvariable=value, show="●" if secret else "")
        entry.grid(row=row, column=0, sticky="ew", pady=4)
        ttk.Label(frame, text=label).grid(row=row, column=3, sticky="e", padx=(10, 0))
        if filetypes:
            def browse():
                selected = filedialog.askopenfilename(filetypes=filetypes)
                if selected:
                    value.set(selected)
            ttk.Button(frame, text="انتخاب فایل", command=browse).grid(row=row, column=1, padx=4)
        if secret:
            show = tk.BooleanVar()
            ttk.Checkbutton(frame, text="نمایش", variable=show,
                            command=lambda: entry.configure(show="" if show.get() else "●")).grid(row=row, column=2)

    add_field(0, "source", "لینک VLESS Reality یا JSON", secret=True, filetypes=[("Xray JSON", "*.json")])
    add_field(1, "xray", "مسیر xray.exe", filetypes=[("Xray", "*.exe"), ("همه", "*")])
    add_field(2, "url", "آدرس فایل تست", DEFAULT_URL)
    add_field(3, "rounds", "تعداد دور تست (۱ تا ۵)", "3")
    add_field(4, "seconds", "مهلت هر دانلود (۳ تا ۳۰ ثانیه)", "8")

    catalog_label = ttk.Label(frame, text="۲۰۰ دامنهٔ اول Tranco + ۵۰ دامنهٔ کم‌رتبه‌تر + SNI کانفیگ")
    catalog_label.grid(row=5, column=0, sticky="w", pady=5)
    buttons = ttk.Frame(frame)
    buttons.grid(row=5, column=1, columnspan=3, sticky="e")
    progress = ttk.Progressbar(frame, mode="determinate")
    progress.grid(row=6, column=0, sticky="ew", pady=(5, 10))
    status = tk.StringVar(value="آماده")
    ttk.Label(frame, textvariable=status).grid(row=6, column=1, columnspan=3, sticky="e", padx=(6, 0))

    panes = ttk.Panedwindow(frame, orient="horizontal")
    panes.grid(row=7, column=0, columnspan=4, sticky="nsew")

    def add_table(title, columns):
        panel = ttk.Labelframe(panes, text=title, padding=7)
        panel.columnconfigure(0, weight=1)
        panel.rowconfigure(0, weight=1)
        identifiers = [key for key, _, _ in columns]
        tree = ttk.Treeview(panel, columns=identifiers, show="headings", selectmode="browse")
        for key, label, width in columns:
            tree.heading(key, text=label)
            tree.column(key, width=width, minwidth=48, stretch=key in {"name", "state"}, anchor="center")
        scrollbar = ttk.Scrollbar(panel, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=scrollbar.set)
        tree.grid(row=0, column=0, sticky="nsew")
        scrollbar.grid(row=0, column=1, sticky="ns")
        panes.add(panel, weight=1)
        return tree

    all_table = add_table("دامنه‌های آزمایش", [("name", "دامنه", 150), ("rank", "رتبهٔ Tranco", 80),
                                              ("state", "وضعیت آخرین تست", 190)])
    success_table = add_table("دامنه‌های موفق", [("name", "دامنه", 150), ("speed", "میانه Mbps", 90),
                                               ("count", "موفق / دور", 85)])
    all_table.tag_configure("testing", background="#deebff")
    all_table.tag_configure("ok", foreground="#087548")

    def worker(args):
        try:
            benchmark(*args, stop, events)
        except Cancelled:
            events.put(("done", "تست متوقف شد. نتایج قبلی در جدول مانده‌اند."))
        except (OSError, RuntimeError) as error:
            events.put(("done", str(error)))
        else:
            events.put(("done", "آزمایش همهٔ دامنه‌ها تمام شد."))

    def start():
        nonlocal active, total, completed
        try:
            outbound = load_outbound(fields["source"].get())
            reality = outbound["streamSettings"]["realitySettings"]
            catalog = candidate_domains(normalize_domain(reality["serverName"]))
            xray = fields["xray"].get().strip() or shutil.which("xray.exe") or shutil.which("xray")
            if not xray or not Path(xray).is_file():
                raise ValueError("مسیر فایل اجرایی Xray را انتخاب کن.")
            xray = str(Path(xray).resolve())
            curl = shutil.which("curl.exe" if os.name == "nt" else "curl")
            if not curl:
                raise ValueError("curl در دسترس نیست.")
            url = fields["url"].get().strip()
            parsed = urlsplit(url)
            if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username:
                raise ValueError("آدرس فایل دانلود باید یک URL معتبر HTTP یا HTTPS باشد.")
            rounds = int(fields["rounds"].get())
            seconds = int(fields["seconds"].get())
            if not 1 <= rounds <= 5 or not 3 <= seconds <= 30:
                raise ValueError("تعداد دور یا مهلت دانلود خارج از محدوده است.")
        except (ValueError, KeyError, AttributeError, IndexError, TypeError, OSError) as error:
            message = str(error) if isinstance(error, ValueError) and not isinstance(error, json.JSONDecodeError) else (
                "لینک یا فایل کانفیگ خوانده نشد. یک لینک VLESS Reality یا خروجی JSON معتبر انتخاب کن.")
            messagebox.showerror("ورودی نامعتبر", message)
            return

        all_table.delete(*all_table.get_children())
        success_table.delete(*success_table.get_children())
        successes.clear()
        for domain, rank in catalog.items():
            all_table.insert("", "end", iid=domain, values=(domain, rank or "—", "در صف"))
        completed = 0
        total = len(catalog) * rounds
        progress.configure(maximum=total, value=0)
        stop.clear()
        active = True
        start_button.state(["disabled"])
        stop_button.state(["!disabled"])
        args = curl, xray, outbound, catalog, url, seconds, rounds
        threading.Thread(target=worker, args=(args,), daemon=True).start()

    def poll():
        nonlocal active, completed
        try:
            while True:
                event = events.get_nowait()
                if event[0] == "testing":
                    _, domain, attempt = event
                    status.set(f"{completed}/{total}  |  {domain}")
                    all_table.set(domain, "state", f"در حال تست • دور {attempt}")
                    all_table.item(domain, tags=("testing",))
                    all_table.see(domain)
                elif event[0] == "sample":
                    _, domain, attempt, speed, detail, count, median = event
                    completed += 1
                    progress.configure(value=completed)
                    label = f"{speed:.2f} Mbps" if speed is not None else detail
                    all_table.set(domain, "state", f"{label} • دور {attempt}")
                    all_table.item(domain, tags=("ok",) if speed is not None else ())
                    if median is not None:
                        successes[domain] = median
                        values = (domain, f"{median:.2f}", f"{count}/{attempt}")
                        if success_table.exists(domain):
                            success_table.item(domain, values=values)
                        else:
                            success_table.insert("", "end", iid=domain, values=values)
                        ordered = sorted(successes, key=lambda name: (-successes[name], name))
                        success_table.set_children("", *ordered)
                elif event[0] == "done":
                    active = False
                    status.set(f"{len(successes)} دامنهٔ موفق  |  {event[1]}")
                    start_button.state(["!disabled"])
                    stop_button.state(["disabled"])
                    if closing:
                        root.destroy()
                        return
        except queue.Empty:
            pass
        root.after(100, poll)

    def close():
        nonlocal closing
        if active:
            closing = True
            stop.set()
        else:
            root.destroy()

    start_button = ttk.Button(buttons, text="شروع تست", command=start)
    start_button.pack(side="right", padx=4)
    stop_button = ttk.Button(buttons, text="توقف", command=stop.set, state="disabled")
    stop_button.pack(side="right")
    root.protocol("WM_DELETE_WINDOW", close)
    root.after(100, poll)
    root.mainloop()


if __name__ == "__main__":
    application()

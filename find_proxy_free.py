import concurrent.futures
import threading
import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext
import requests
import time
import winreg
import subprocess
import psutil
from collections import defaultdict, deque
from datetime import datetime, timedelta

# -------------------- تنظیمات --------------------
PROXY_URL = "https://raw.githubusercontent.com/komutan234/Proxy-List-Free/main/proxies/http.txt"
YOUTUBE_TEST = "https://www.youtube.com/"
IP_CHECK = "http://httpbin.org/ip"
HEADERS_CHECK = "http://httpbin.org/headers"
MAX_WORKERS = 20
TIMEOUT = 6

# برای تشخیص حمله: آستانه‌ها
SCAN_THRESHOLD = 5          # تعداد پورت‌های مختلف از یک IP
SCAN_WINDOW_SEC = 10        # پنجره زمانی (ثانیه)
FLOOD_THRESHOLD = 10        # کانکشن‌های همزمان به یک پورت از یک IP
ALERT_COOLDOWN = 30         # فاصله بین هشدارهای تکراری (ثانیه)
# -----------------------------------------------

# --------------------- کلاس پروکسی (مانند قبل) --------------------
class ProxyManager:
    def __init__(self):
        self.proxies = []
        self.working = []
        self.stop_flag = threading.Event()

    def download(self):
        r = requests.get(PROXY_URL, timeout=10)
        raw = r.text.strip().split('\n')
        self.proxies = [p.strip() for p in raw if p.strip() and ':' in p]

    def test_one(self, proxy, check_anonymity):
        if self.stop_flag.is_set():
            return None
        proxy_dict = {"http": f"http://{proxy}", "https": f"http://{proxy}"}
        try:
            start = time.time()
            r = requests.get(YOUTUBE_TEST, proxies=proxy_dict, timeout=TIMEOUT)
            if r.status_code != 200 or "youtube" not in r.text.lower():
                return None
            speed = time.time() - start
        except:
            return None

        anonymity = "Anonymous"
        if check_anonymity:
            try:
                r2 = requests.get(HEADERS_CHECK, proxies=proxy_dict, timeout=5)
                if r2.status_code == 200:
                    headers = r2.json().get("headers", {})
                    if "X-Forwarded-For" in headers or "Via" in headers:
                        anonymity = "Transparent"
            except:
                pass
        return (proxy, round(speed, 2), anonymity)

    def test_all_concurrent(self, callback_progress, check_anonymity, max_test=None):
        self.stop_flag.clear()
        proxies_to_test = self.proxies[:max_test] if max_test else self.proxies
        results = []
        total = len(proxies_to_test)
        completed = 0

        with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
            future_to_proxy = {
                executor.submit(self.test_one, p, check_anonymity): p for p in proxies_to_test
            }
            for future in concurrent.futures.as_completed(future_to_proxy):
                if self.stop_flag.is_set():
                    for f in future_to_proxy:
                        f.cancel()
                    break
                res = future.result()
                completed += 1
                callback_progress(completed, total)
                if res is not None:
                    results.append(res)
        return results

    def stop(self):
        self.stop_flag.set()

# -------------------- ابزارهای سیستم --------------------
def set_system_proxy(proxy_str):
    key = winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                         r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                         0, winreg.KEY_SET_VALUE)
    winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 1)
    winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, proxy_str)
    winreg.CloseKey(key)

def disable_system_proxy():
    key = winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                         r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                         0, winreg.KEY_SET_VALUE)
    winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 0)
    try:
        winreg.DeleteValue(key, "ProxyServer")
    except FileNotFoundError:
        pass
    winreg.CloseKey(key)

def get_ip(proxy=None):
    proxies = {"http": f"http://{proxy}", "https": f"http://{proxy}"} if proxy else None
    try:
        r = requests.get(IP_CHECK, proxies=proxies, timeout=5)
        return r.json()["origin"]
    except:
        return "نامشخص"

def block_ip_firewall(ip):
    """بلاک کردن یک IP در فایروال ویندوز (ورودی و خروجی)"""
    try:
        rule_name = f"Block_{ip.replace('.', '_')}"
        # حذف قانون قبلی اگر وجود دارد
        subprocess.run(f'netsh advfirewall firewall delete rule name="{rule_name}"', shell=True, capture_output=True)
        # اضافه کردن قانون برای مسدود کردن ترافیک ورودی و خروجی
        subprocess.run(f'netsh advfirewall firewall add rule name="{rule_name}" dir=in interface=any action=block remoteip={ip}', shell=True, check=True)
        subprocess.run(f'netsh advfirewall firewall add rule name="{rule_name}_out" dir=out interface=any action=block remoteip={ip}', shell=True, check=True)
        return True, f"IP {ip} با موفقیت بلاک شد."
    except subprocess.CalledProcessError as e:
        return False, f"خطا در بلاک کردن IP: {e}\n(ممکن است نیاز به دسترسی ادمین داشته باشید)"

# -------------------- کلاس مانیتورینگ پورت --------------------
class PortMonitor:
    def __init__(self):
        self.connections_cache = []  # لیست قبلی برای تشخیص تغییرات
        self.alert_history = defaultdict(float)  # آخرین زمان هشدار برای هر IP یا پورت
        self.scan_tracker = defaultdict(lambda: deque(maxlen=200))  # IP -> deque of (time, port)
        self.stop_event = threading.Event()
        self.lock = threading.Lock()

    def get_open_ports(self):
        """بازگرداندن لیست اتصالات (پورت‌های گوش‌دهنده و برقرار)"""
        ports = []
        for conn in psutil.net_connections(kind='all'):
            if conn.status == 'LISTEN' or (conn.laddr and conn.laddr.port):
                local_addr = conn.laddr.ip if conn.laddr else ''
                port = conn.laddr.port if conn.laddr else ''
                pid = conn.pid
                try:
                    proc = psutil.Process(pid) if pid else None
                    name = proc.name() if proc else ''
                except:
                    name = ''
                ports.append({
                    'local_ip': local_addr,
                    'port': port,
                    'protocol': 'TCP' if conn.type == 1 else 'UDP' if conn.type == 2 else str(conn.type),
                    'status': conn.status,
                    'pid': pid,
                    'name': name,
                    'remote_ip': conn.raddr.ip if conn.raddr else '',
                    'remote_port': conn.raddr.port if conn.raddr else ''
                })
        return ports

    def detect_attacks(self, current_connections):
        """تحلیل و بازگرداندن هشدارها"""
        alerts = []
        now = time.time()
        # به‌روزرسانی ردیاب اسکن
        for conn in current_connections:
            if conn['remote_ip'] and conn['status'] == 'ESTABLISHED':
                remote_ip = conn['remote_ip']
                local_port = conn['port']
                self.scan_tracker[remote_ip].append((now, local_port))

        # پاکسازی رکوردهای قدیمی
        for ip, times_ports in list(self.scan_tracker.items()):
            while times_ports and times_ports[0][0] < now - SCAN_WINDOW_SEC:
                times_ports.popleft()
            if not times_ports:
                del self.scan_tracker[ip]

        # تشخیص پورت اسکن: یک IP به چندین پورت مختلف متصل شده
        for ip, times_ports in self.scan_tracker.items():
            unique_ports = set(p for t, p in times_ports)
            if len(unique_ports) >= SCAN_THRESHOLD:
                if self._can_alert(ip, now):
                    alerts.append(f"⚠️ پورت اسکن از IP {ip} (تعداد پورت‌های هدف: {len(unique_ports)})")
                    self.alert_history[ip] = now

        # تشخیص حمله flood به یک پورت خاص (ارتباطات زیاد از یک IP به یک پورت)
        port_ip_counter = defaultdict(int)
        for conn in current_connections:
            if conn['remote_ip'] and conn['status'] == 'ESTABLISHED':
                key = (conn['port'], conn['remote_ip'])
                port_ip_counter[key] += 1
        for (port, ip), count in port_ip_counter.items():
            if count >= FLOOD_THRESHOLD:
                alert_key = f"{ip}:{port}_flood"
                if self._can_alert(alert_key, now):
                    alerts.append(f"🔥 حمله سیل‌آسا: {count} اتصال از IP {ip} به پورت {port}")
                    self.alert_history[alert_key] = now

        return alerts

    def _can_alert(self, key, now):
        last = self.alert_history.get(key, 0)
        return (now - last) > ALERT_COOLDOWN

# -------------------- تب پروکسی --------------------
class ProxyManagerTab(ttk.Frame):
    def __init__(self, parent, app):
        super().__init__(parent)
        self.app = app
        self.manager = ProxyManager()
        self.working_proxies = []
        self.active_proxy = None
        self._build()

    def _build(self):
        # هشدار امنیتی
        lbl = tk.Label(self, text="⚠️ هشدار: پروکسی‌های رایگان امن نیستند! برای سایت‌های حساس استفاده نکنید.", fg="red")
        lbl.pack(pady=5)

        # بخش ۱: دانلود
        f1 = ttk.LabelFrame(self, text="۱. دانلود پروکسی‌ها")
        f1.pack(fill="x", padx=5, pady=5)
        self.btn_dl = ttk.Button(f1, text="دانلود از گیت‌هاب", command=self.download)
        self.btn_dl.pack(side="left", padx=5)
        self.lbl_count = ttk.Label(f1, text="پروکسی: ۰")
        self.lbl_count.pack(side="left", padx=10)

        # بخش ۲: تنظیمات تست
        f2 = ttk.LabelFrame(self, text="۲. تنظیمات تست")
        f2.pack(fill="x", padx=5, pady=5)
        ttk.Label(f2, text="حداکثر تعداد تست:").pack(side="left", padx=5)
        self.max_test_var = tk.IntVar(value=0)
        ttk.Entry(f2, textvariable=self.max_test_var, width=6).pack(side="left")
        self.chk_anon_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(f2, text="فقط پروکسی‌های ناشناس (Anonymous)", variable=self.chk_anon_var).pack(side="left", padx=10)

        # بخش ۳: تست
        f3 = ttk.LabelFrame(self, text="۳. تست هم‌زمان")
        f3.pack(fill="x", padx=5, pady=5)
        self.btn_test = ttk.Button(f3, text="شروع تست", command=self.start_test)
        self.btn_test.pack(side="left", padx=5)
        self.btn_stop = ttk.Button(f3, text="توقف", command=self.stop_test, state="disabled")
        self.btn_stop.pack(side="left", padx=5)
        self.progress = ttk.Progressbar(f3, length=200, mode="determinate")
        self.progress.pack(side="left", padx=10)
        self.lbl_progress = ttk.Label(f3, text="0/0")
        self.lbl_progress.pack(side="left")

        # لیست نتایج
        f4 = ttk.LabelFrame(self, text="۴. پروکسی‌های سالم (انتخاب کنید)")
        f4.pack(fill="both", expand=True, padx=5, pady=5)
        self.listbox = tk.Listbox(f4, height=8, font=("Courier", 9))
        self.listbox.pack(side="left", fill="both", expand=True)
        ttk.Scrollbar(f4, command=self.listbox.yview).pack(side="right", fill="y")
        self.listbox.config(yscrollcommand=lambda *a: a)

        # بخش ۵: فعال‌سازی / بلاک
        f5 = ttk.LabelFrame(self, text="۵. عملیات")
        f5.pack(fill="x", padx=5, pady=5)
        self.btn_activate = ttk.Button(f5, text="فعال‌سازی روی ویندوز", command=self.activate)
        self.btn_activate.pack(side="left", padx=5)
        self.btn_deactivate = ttk.Button(f5, text="غیرفعال‌سازی", command=self.deactivate)
        self.btn_deactivate.pack(side="left", padx=5)
        self.btn_block = ttk.Button(f5, text="بلاک کردن IP (امنیتی)", command=self.block_selected)
        self.btn_block.pack(side="left", padx=20)
        self.lbl_ip = ttk.Label(f5, text="IP فعلی: ---")
        self.lbl_ip.pack(side="left", padx=10)

        # لاگ
        f6 = ttk.LabelFrame(self, text="گزارش")
        f6.pack(fill="both", padx=5, pady=5)
        self.log = scrolledtext.ScrolledText(f6, height=5, state="disabled")
        self.log.pack(fill="both")

    def log_msg(self, text):
        self.log.config(state="normal")
        self.log.insert(tk.END, text + "\n")
        self.log.see(tk.END)
        self.log.config(state="disabled")

    def update_buttons(self):
        state_dl = "normal" if not self.manager.proxies else "disabled"
        self.btn_dl.config(state=state_dl)
        self.btn_test.config(state="normal" if self.manager.proxies else "disabled")
        self.btn_activate.config(state="normal" if self.working_proxies else "disabled")

    def download(self):
        try:
            self.manager.download()
            self.lbl_count.config(text=f"پروکسی: {len(self.manager.proxies)}")
            self.log_msg(f"{len(self.manager.proxies)} پروکسی دانلود شد.")
            self.working_proxies.clear()
            self.listbox.delete(0, tk.END)
        except Exception as e:
            messagebox.showerror("خطا", str(e))
        self.update_buttons()

    def start_test(self):
        self.btn_test.config(state="disabled")
        self.btn_stop.config(state="normal")
        self.manager.stop_flag.clear()
        threading.Thread(target=self._run_test, daemon=True).start()

    def _run_test(self):
        max_test = self.max_test_var.get() if self.max_test_var.get() > 0 else None
        check_anon = self.chk_anon_var.get()
        self.log_msg("شروع تست هم‌زمان...")

        def progress_callback(completed, total):
            self.progress["maximum"] = total
            self.progress["value"] = completed
            self.lbl_progress.config(text=f"{completed}/{total}")
            self.update_idletasks()

        results = self.manager.test_all_concurrent(progress_callback, check_anon, max_test)
        if check_anon:
            results = [r for r in results if r[2] == "Anonymous"]
        results.sort(key=lambda x: x[1])

        self.working_proxies = results
        self.listbox.delete(0, tk.END)
        for proxy, speed, anon in results:
            status = "✔️" if anon == "Anonymous" else "⚠️ شفاف"
            self.listbox.insert(tk.END, f"{proxy}  [{speed}s]  {status}")

        self.log_msg(f"تست پایان یافت. {len(results)} پروکسی سالم.")
        self.btn_test.config(state="normal")
        self.btn_stop.config(state="disabled")
        self.update_buttons()

    def stop_test(self):
        self.manager.stop()
        self.btn_stop.config(state="disabled")
        self.log_msg("تست متوقف شد.")

    def activate(self):
        sel = self.listbox.curselection()
        if not sel:
            messagebox.showwarning("انتخاب", "یک پروکسی انتخاب کنید.")
            return
        entry = self.listbox.get(sel[0]).split()[0]
        try:
            set_system_proxy(entry)
            self.active_proxy = entry
            ip = get_ip(entry)
            self.lbl_ip.config(text=f"IP: {ip}")
            self.log_msg(f"پروکسی فعال شد: {entry} | IP جدید: {ip}")
            messagebox.showinfo("موفق", "پروکسی سیستم تنظیم شد.\nمرورگر خود را ببندید و دوباره باز کنید.")
        except Exception as e:
            messagebox.showerror("خطا", str(e))

    def deactivate(self):
        try:
            disable_system_proxy()
            self.active_proxy = None
            ip = get_ip()
            self.lbl_ip.config(text=f"IP: {ip}")
            self.log_msg("پروکسی غیرفعال شد.")
        except Exception as e:
            messagebox.showerror("خطا", str(e))

    def block_selected(self):
        """بلاک کردن IP پروکسی انتخاب‌شده (برای موارد ناامن)"""
        sel = self.listbox.curselection()
        if not sel:
            messagebox.showwarning("انتخاب", "یک پروکسی را انتخاب کنید.")
            return
        entry = self.listbox.get(sel[0]).split()[0]  # ip:port
        ip = entry.split(":")[0]
        if messagebox.askyesno("تأیید بلاک", f"آیا مطمئنید که می‌خواهید IP {ip} را در فایروال بلاک کنید؟"):
            success, msg = block_ip_firewall(ip)
            if success:
                self.log_msg(msg)
                messagebox.showinfo("بلاک شد", msg)
            else:
                messagebox.showerror("خطا", msg)

# -------------------- تب مانیتورینگ پورت --------------------
class PortMonitorTab(ttk.Frame):
    def __init__(self, parent, app):
        super().__init__(parent)
        self.app = app
        self.monitor = PortMonitor()
        self.refresh_after = None  # برای زمان‌بندی رفرش خودکار
        self._build()

    def _build(self):
        # کنترل‌ها
        ctrl_frame = ttk.Frame(self)
        ctrl_frame.pack(fill="x", padx=5, pady=5)

        ttk.Button(ctrl_frame, text="رفرش دستی", command=self.refresh_ports).pack(side="left", padx=5)
        ttk.Label(ctrl_frame, text="رفرش خودکار (ثانیه):").pack(side="left", padx=(20,5))
        self.auto_refresh_var = tk.IntVar(value=5)
        ttk.Spinbox(ctrl_frame, from_=1, to=60, textvariable=self.auto_refresh_var, width=4, command=self.toggle_auto_refresh).pack(side="left")
        self.auto_check_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(ctrl_frame, text="فعال", variable=self.auto_check_var, command=self.toggle_auto_refresh).pack(side="left", padx=5)
        ttk.Button(ctrl_frame, text="بلاک IP انتخاب‌شده", command=self.block_selected).pack(side="left", padx=20)

        # جدول پورت‌ها
        table_frame = ttk.Frame(self)
        table_frame.pack(fill="both", expand=True, padx=5, pady=5)

        columns = ("local", "port", "proto", "state", "pid", "program", "remote")
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings", height=12)
        self.tree.heading("local", text="IP محلی")
        self.tree.heading("port", text="پورت")
        self.tree.heading("proto", text="پروتکل")
        self.tree.heading("state", text="وضعیت")
        self.tree.heading("pid", text="PID")
        self.tree.heading("program", text="برنامه")
        self.tree.heading("remote", text="IP/پورت راه دور")
        self.tree.column("local", width=100)
        self.tree.column("port", width=60)
        self.tree.column("proto", width=60)
        self.tree.column("state", width=80)
        self.tree.column("pid", width=60)
        self.tree.column("program", width=150)
        self.tree.column("remote", width=200)

        scroll = ttk.Scrollbar(table_frame, command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")

        # لاگ هشدارها
        alert_frame = ttk.LabelFrame(self, text="هشدارهای امنیتی")
        alert_frame.pack(fill="both", padx=5, pady=5)
        self.alert_log = scrolledtext.ScrolledText(alert_frame, height=5, state="disabled", fg="red")
        self.alert_log.pack(fill="both")

        self.toggle_auto_refresh()
        self.refresh_ports()

    def log_alert(self, msg):
        self.alert_log.config(state="normal")
        self.alert_log.insert(tk.END, f"{datetime.now().strftime('%H:%M:%S')}  {msg}\n")
        self.alert_log.see(tk.END)
        self.alert_log.config(state="disabled")

    def refresh_ports(self):
        """به‌روزرسانی جدول و تشخیص حمله"""
        connections = self.monitor.get_open_ports()
        # پاک کردن جدول
        for row in self.tree.get_children():
            self.tree.delete(row)
        # پر کردن جدول
        for conn in connections:
            self.tree.insert("", "end", values=(
                conn['local_ip'],
                conn['port'],
                conn['protocol'],
                conn['status'],
                conn['pid'] if conn['pid'] else '',
                conn['name'],
                f"{conn['remote_ip']}:{conn['remote_port']}" if conn['remote_ip'] else ''
            ))
        # تشخیص حمله
        alerts = self.monitor.detect_attacks(connections)
        for alert in alerts:
            self.log_alert(alert)
            # نوتیفیکیشن popup فقط برای هشدارهای جدید
            if "🔥" in alert or "⚠️" in alert:
                threading.Thread(target=lambda: messagebox.showwarning("هشدار امنیتی", alert)).start()

        # زمان‌بندی رفرش بعدی در صورت فعال بودن خودکار
        if self.auto_check_var.get():
            interval = self.auto_refresh_var.get() * 1000  # میلی‌ثانیه
            if self.refresh_after:
                self.after_cancel(self.refresh_after)
            self.refresh_after = self.after(interval, self.refresh_ports)

    def toggle_auto_refresh(self):
        if self.auto_check_var.get():
            self.refresh_ports()
        else:
            if self.refresh_after:
                self.after_cancel(self.refresh_after)
                self.refresh_after = None

    def block_selected(self):
        """بلاک کردن IP انتخاب‌شده از ردیف جدول"""
        selected = self.tree.selection()
        if not selected:
            messagebox.showwarning("انتخاب", "یک ردیف را انتخاب کنید.")
            return
        values = self.tree.item(selected[0])['values']
        remote = values[6]  # remote ip:port
        if remote:
            ip = remote.split(":")[0]
            if ip and ip != '0.0.0.0':
                if messagebox.askyesno("تأیید بلاک", f"آیا می‌خواهید IP {ip} را در فایروال بلاک کنید؟"):
                    success, msg = block_ip_firewall(ip)
                    if success:
                        self.log_alert(f"IP {ip} بلاک شد.")
                        messagebox.showinfo("بلاک شد", msg)
                    else:
                        messagebox.showerror("خطا", msg)
            else:
                messagebox.showwarning("نامعتبر", "IP معتبری برای بلاک وجود ندارد.")
        else:
            messagebox.showwarning("اطلاعات ناقص", "این اتصال IP راه دور ندارد.")

# -------------------- برنامه اصلی با تب‌ها --------------------
class App:
    def __init__(self, root):
        self.root = root
        self.root.title("مدیریت پروکسی و مانیتورینگ پورت")
        self.root.geometry("850x700")

        notebook = ttk.Notebook(root)
        notebook.pack(fill="both", expand=True, padx=5, pady=5)

        self.proxy_tab = ProxyManagerTab(notebook, self)
        notebook.add(self.proxy_tab, text="پروکسی منیجر")

        self.port_tab = PortMonitorTab(notebook, self)
        notebook.add(self.port_tab, text="مانیتورینگ پورت")

if __name__ == "__main__":
    root = tk.Tk()
    app = App(root)
    root.mainloop()
import hashlib
import os
import shutil
import csv
from datetime import datetime
import threading
import time
import mysql.connector
from mysql.connector import Error
import tkinter as tk
from tkinter import filedialog, messagebox
import customtkinter as ctk
import psutil

# NEW: Imports for the Tripwire
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

try:
    import yara
    YARA_AVAILABLE = True
except ImportError:
    YARA_AVAILABLE = False

# --- Configuration ---
DB_HOST = "127.0.0.1"
DB_USER = "root"
DB_PASS = "sicilian7opening"
DB_NAME = "virus_dnas"
QUARANTINE_FOLDER = "Quarantine_Vault"
HONEYPOT_FOLDER = "System_Data_Do_Not_Modify" # The Tripwire Trap

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

# --- 1. Database & Honeypot Setup ---
def initialize_system():
    # 1. Setup Database
    try:
        conn = mysql.connector.connect(host=DB_HOST, user=DB_USER, password=DB_PASS)
        cursor = conn.cursor()
        cursor.execute(f"CREATE DATABASE IF NOT EXISTS {DB_NAME}")
        cursor.execute(f"USE {DB_NAME}")
        
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS signatures (
                hash VARCHAR(64) PRIMARY KEY,
                threat_name VARCHAR(255) NOT NULL
            )
        """)
        
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS scan_logs (
                id INT AUTO_INCREMENT PRIMARY KEY,
                scan_time DATETIME,
                filepath VARCHAR(500),
                result VARCHAR(100)
            )
        """)

        malware_dna = [
            ("5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8", "Trojan.Fake.A"),
            ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "Adware.EmptyFile.B"),
        ]
        cursor.executemany("INSERT IGNORE INTO signatures (hash, threat_name) VALUES (%s, %s)", malware_dna)
        conn.commit()
    except Error as e:
        print(f"🚨 DB ERROR: {e}")
    finally:
        if 'conn' in locals() and conn.is_connected(): cursor.close(); conn.close()

    # 2. Setup Honeypot (Tripwire)
    if not os.path.exists(HONEYPOT_FOLDER):
        os.makedirs(HONEYPOT_FOLDER)
        # Create juicy bait files
        with open(os.path.join(HONEYPOT_FOLDER, "passwords.txt"), "w") as f:
            f.write("admin:password123\nbank:123456")
        with open(os.path.join(HONEYPOT_FOLDER, "financials.csv"), "w") as f:
            f.write("Account,Balance\nChecking,50000")
        
        # NOTE: For your defense, we leave this visible so you can demo it.
        # In a real app, we would use os.system(f"attrib +h {HONEYPOT_FOLDER}") to hide it.

# --- 2. NEW: The Ransomware Tripwire Logic ---
def trigger_tripwire_alert(filepath, action):
    """Fires a massive warning when the honeypot is touched."""
    log_scan(filepath, f"RANSOMWARE BEHAVIOR: {action}")
    
    # Force the app window to the very front of the screen
    app.attributes('-topmost', True)
    
    messagebox.showwarning(
        "🚨 CRITICAL THREAT DETECTED 🚨", 
        f"RANSOMWARE BEHAVIOR DETECTED!\n\nAn unknown process just {action} a protected Honeypot file:\n{filepath}\n\nImmediate system scan recommended!"
    )
    
    app.attributes('-topmost', False)
    load_history()

class TripwireHandler(FileSystemEventHandler):
    """Listens for changes in the Honeypot folder."""
    def on_modified(self, event):
        if not event.is_directory:
            # app.after forces the GUI thread to show the popup safely
            app.after(0, trigger_tripwire_alert, event.src_path, "MODIFIED")

    def on_deleted(self, event):
        if not event.is_directory:
            app.after(0, trigger_tripwire_alert, event.src_path, "DELETED")

def start_tripwire():
    """Runs the watchdog observer in a background thread."""
    event_handler = TripwireHandler()
    observer = Observer()
    observer.schedule(event_handler, HONEYPOT_FOLDER, recursive=True)
    observer.start()
    
    # We don't want this thread to block the app from closing
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
    observer.join()

# --- 3. Core Scanning Logic ---
def log_scan(filepath, result):
    try:
        conn = mysql.connector.connect(host=DB_HOST, user=DB_USER, password=DB_PASS, database=DB_NAME)
        cursor = conn.cursor()
        now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        cursor.execute("INSERT INTO scan_logs (scan_time, filepath, result) VALUES (%s, %s, %s)", (now, filepath, result))
        conn.commit()
    except Error: pass
    finally:
        if 'conn' in locals() and conn.is_connected(): cursor.close(); conn.close()

def check_db_for_threat(file_hash):
    try:
        conn = mysql.connector.connect(host=DB_HOST, user=DB_USER, password=DB_PASS, database=DB_NAME)
        cursor = conn.cursor()
        cursor.execute("SELECT threat_name FROM signatures WHERE hash = %s", (file_hash,))
        result = cursor.fetchone() 
        return result[0] if result else None
    except Error: return None

def calculate_file_hash(filepath):
    sha256_hash = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()
    except Exception: return None

def quarantine_file(filepath):
    if not os.path.exists(QUARANTINE_FOLDER): os.makedirs(QUARANTINE_FOLDER)
    filename = os.path.basename(filepath)
    try:
        shutil.move(filepath, os.path.join(QUARANTINE_FOLDER, filename))
        return True
    except Exception: return False

def scan_file(filepath, bulk_mode=False):
    file_hash = calculate_file_hash(filepath)
    if not file_hash: return False

    threat_name = check_db_for_threat(file_hash)

    if threat_name:
        log_scan(filepath, f"THREAT: {threat_name}")
        if messagebox.askyesno("Threat Detected!", f"🚨 Threat: {threat_name}\nMove to Quarantine?"):
            quarantine_file(filepath)
            log_scan(filepath, "QUARANTINED")
        return True
    else:
        log_scan(filepath, "CLEAN")
        if not bulk_mode: messagebox.showinfo("Clean", "✅ File is clean.")
        return False

def scan_directory(directory_path):
    files_scanned = 0
    threats_found = 0
    total_files = sum([len(files) for r, d, files in os.walk(directory_path)])
    if total_files == 0: return

    progress_bar.set(0)
    for root, dirs, files in os.walk(directory_path):
        for file in files:
            full_path = os.path.join(root, file)
            files_scanned += 1
            status_label.configure(text=f"Scanning: {file[:30]}...")
            progress_bar.set(files_scanned / total_files)
            app.update()
            
            if scan_file(full_path, bulk_mode=True): threats_found += 1

    status_label.configure(text="Scan Complete.")
    progress_bar.set(1)
    messagebox.showinfo("Report", f"📊 Scanned: {files_scanned}\n🚨 Threats: {threats_found}")
    load_history()

# --- 4. Process Memory Scanner ---
def scan_running_processes():
    status_label.configure(text="Scanning RAM...")
    app.update()
    threats = 0
    for proc in psutil.process_iter(['name', 'exe']):
        try:
            exe_path = proc.info['exe']
            if exe_path and os.path.exists(exe_path):
                threat_name = check_db_for_threat(calculate_file_hash(exe_path))
                if threat_name:
                    threats += 1
                    messagebox.showwarning("ACTIVE THREAT", f"🚨 Active Malware in RAM!\nProcess: {proc.info['name']}")
                    log_scan(exe_path, f"ACTIVE RAM THREAT: {threat_name}")
        except (psutil.NoSuchProcess, psutil.AccessDenied): pass
            
    status_label.configure(text="RAM Scan Complete.")
    if threats == 0: messagebox.showinfo("Memory Scan", "✅ No active threats found.")
    load_history()

# --- 5. Logs & Export ---
def load_history():
    history_textbox.configure(state="normal")
    history_textbox.delete("1.0", "end")
    try:
        conn = mysql.connector.connect(host=DB_HOST, user=DB_USER, password=DB_PASS, database=DB_NAME)
        cursor = conn.cursor()
        cursor.execute("SELECT scan_time, filepath, result FROM scan_logs ORDER BY id DESC LIMIT 50")
        for (time, path, res) in cursor.fetchall():
            history_textbox.insert("end", f"[{time}] {os.path.basename(path)} -> {res}\n")
    except Error: pass
    finally:
        history_textbox.configure(state="disabled")

def export_logs():
    try:
        conn = mysql.connector.connect(host=DB_HOST, user=DB_USER, password=DB_PASS, database=DB_NAME)
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM scan_logs")
        with open("Scan_Report.csv", "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["ID", "Time", "File Path", "Result"])
            writer.writerows(cursor.fetchall())
        messagebox.showinfo("Export Success", "✅ Logs exported to Scan_Report.csv")
    except Exception as e: messagebox.showerror("Export Failed", str(e))

# --- 6. GUI Construction & Launch ---
def browse_file_cmd():
    path = filedialog.askopenfilename()
    if path: scan_file(path); load_history()

def browse_folder_cmd():
    path = filedialog.askdirectory()
    if path: scan_directory(path)

if __name__ == "__main__":
    initialize_system()

    # Start the Tripwire in a background thread so the GUI doesn't freeze
    tripwire_thread = threading.Thread(target=start_tripwire, daemon=True)
    tripwire_thread.start()

    # Main Window
    app = ctk.CTk()
    app.title("Enterprise Security Suite")
    app.geometry("550x480")
    app.resizable(False, False)

    tabview = ctk.CTkTabview(app, width=500, height=430)
    tabview.pack(padx=20, pady=20)

    tab_scanner = tabview.add("🔍 File Scanner")
    tab_tripwire = tabview.add("🪤 Tripwire")
    tab_memory = tabview.add("💻 Memory")
    tab_logs = tabview.add("📊 Logs")

    # Scanner Tab
    ctk.CTkLabel(tab_scanner, text="Target Scanner", font=("Arial", 18, "bold")).pack(pady=10)
    btn_frame = ctk.CTkFrame(tab_scanner, fg_color="transparent")
    btn_frame.pack(pady=10)
    ctk.CTkButton(btn_frame, text="📄 Scan File", command=browse_file_cmd).grid(row=0, column=0, padx=10)
    ctk.CTkButton(btn_frame, text="📁 Scan Folder", command=browse_folder_cmd).grid(row=0, column=1, padx=10)
    progress_bar = ctk.CTkProgressBar(tab_scanner, width=400)
    progress_bar.pack(pady=20)
    progress_bar.set(0)
    status_label = ctk.CTkLabel(tab_scanner, text="Ready.", text_color="gray")
    status_label.pack()

    # Tripwire Tab
    ctk.CTkLabel(tab_tripwire, text="Ransomware Tripwire Active", font=("Arial", 18, "bold"), text_color="lightgreen").pack(pady=20)
    ctk.CTkLabel(tab_tripwire, text="A Honeypot folder has been created.\nIf any process attempts to modify or delete\nfiles inside the honeypot, an alert will trigger.").pack(pady=10)
    ctk.CTkLabel(tab_tripwire, text=f"Monitoring: {HONEYPOT_FOLDER}", text_color="gray").pack(pady=10)

    # Memory Tab
    ctk.CTkLabel(tab_memory, text="Active Threat Detection", font=("Arial", 18, "bold")).pack(pady=10)
    ctk.CTkButton(tab_memory, text="🔬 Scan RAM", command=scan_running_processes, fg_color="darkred", hover_color="red").pack(pady=30)

    # Logs Tab
    history_textbox = ctk.CTkTextbox(tab_logs, width=450, height=200)
    history_textbox.pack(pady=10)
    ctk.CTkButton(tab_logs, text="💾 Export to CSV", command=export_logs).pack()

    load_history()
    app.mainloop()
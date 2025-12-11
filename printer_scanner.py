#!/usr/bin/env python3
"""
Printer IP Scanner Application
A Tkinter-based GUI application to scan network subnets for printers.
Checks common printer ports: 9100 (RAW), 515 (LPD), 631 (IPP/CUPS)
"""

import socket
import threading
import ipaddress
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Optional
import tkinter as tk
from tkinter import ttk, messagebox


@dataclass
class PrinterResult:
    """Represents a discovered printer on the network."""
    ip: str
    hostname: str
    ports: list[int]


class PrinterScanner:
    """Handles network scanning for printers."""

    PRINTER_PORTS = {
        9100: "RAW/JetDirect",
        515: "LPD/LPR",
        631: "IPP/CUPS"
    }

    def __init__(self, timeout: float = 0.5):
        self.timeout = timeout
        self._stop_event = threading.Event()

    def stop(self):
        """Signal the scanner to stop."""
        self._stop_event.set()

    def reset(self):
        """Reset the stop event for a new scan."""
        self._stop_event.clear()

    def check_port(self, ip: str, port: int) -> bool:
        """Check if a specific port is open on the given IP."""
        if self._stop_event.is_set():
            return False
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.timeout)
                result = sock.connect_ex((ip, port))
                return result == 0
        except (socket.error, OSError):
            return False

    def get_hostname(self, ip: str) -> str:
        """Attempt to resolve hostname for an IP address."""
        try:
            hostname, _, _ = socket.gethostbyaddr(ip)
            return hostname
        except (socket.herror, socket.gaierror, socket.timeout):
            return "Unknown"

    def scan_ip(self, ip: str) -> Optional[PrinterResult]:
        """Scan a single IP for open printer ports."""
        if self._stop_event.is_set():
            return None

        open_ports = []
        for port in self.PRINTER_PORTS.keys():
            if self.check_port(ip, port):
                open_ports.append(port)

        if open_ports:
            hostname = self.get_hostname(ip)
            return PrinterResult(ip=ip, hostname=hostname, ports=open_ports)
        return None

    def scan_subnet(self, subnet: str, progress_callback=None, max_workers: int = 50):
        """
        Scan an entire subnet for printers.

        Args:
            subnet: CIDR notation subnet (e.g., "192.168.1.0/24")
            progress_callback: Function to call with (current, total, result) updates
            max_workers: Maximum number of concurrent threads

        Yields:
            PrinterResult objects for discovered printers
        """
        try:
            network = ipaddress.ip_network(subnet, strict=False)
        except ValueError as e:
            raise ValueError(f"Invalid subnet format: {e}")

        hosts = list(network.hosts())
        total = len(hosts)

        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_ip = {
                executor.submit(self.scan_ip, str(ip)): str(ip)
                for ip in hosts
            }

            completed = 0
            for future in as_completed(future_to_ip):
                if self._stop_event.is_set():
                    executor.shutdown(wait=False, cancel_futures=True)
                    break

                completed += 1
                result = future.result()

                if progress_callback:
                    progress_callback(completed, total, result)

                if result:
                    yield result


class PrinterScannerApp:
    """Main application GUI."""

    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("Printer IP Scanner")
        self.root.geometry("800x600")
        self.root.minsize(700, 500)

        # Configure style
        self.style = ttk.Style()
        self.style.theme_use('clam')

        # Scanner instance
        self.scanner = PrinterScanner()
        self.scan_thread: Optional[threading.Thread] = None
        self.is_scanning = False
        self.results: list[PrinterResult] = []

        self._setup_ui()
        self._bind_events()

    def _setup_ui(self):
        """Set up the user interface components."""
        # Main container with padding
        main_frame = ttk.Frame(self.root, padding="10")
        main_frame.grid(row=0, column=0, sticky="nsew")

        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(0, weight=1)
        main_frame.columnconfigure(0, weight=1)
        main_frame.rowconfigure(2, weight=1)

        # === Input Section ===
        input_frame = ttk.LabelFrame(main_frame, text="Scan Configuration", padding="10")
        input_frame.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        input_frame.columnconfigure(1, weight=1)

        # Subnet input
        ttk.Label(input_frame, text="Subnet (CIDR):").grid(row=0, column=0, sticky="w", padx=(0, 10))
        self.subnet_var = tk.StringVar(value="192.168.1.0/24")
        self.subnet_entry = ttk.Entry(input_frame, textvariable=self.subnet_var, width=20)
        self.subnet_entry.grid(row=0, column=1, sticky="w")

        # Timeout input
        ttk.Label(input_frame, text="Timeout (sec):").grid(row=0, column=2, sticky="w", padx=(20, 10))
        self.timeout_var = tk.StringVar(value="0.5")
        self.timeout_entry = ttk.Entry(input_frame, textvariable=self.timeout_var, width=8)
        self.timeout_entry.grid(row=0, column=3, sticky="w")

        # Threads input
        ttk.Label(input_frame, text="Threads:").grid(row=0, column=4, sticky="w", padx=(20, 10))
        self.threads_var = tk.StringVar(value="50")
        self.threads_entry = ttk.Entry(input_frame, textvariable=self.threads_var, width=8)
        self.threads_entry.grid(row=0, column=5, sticky="w")

        # Port info label
        port_info = "Ports scanned: 9100 (RAW), 515 (LPD), 631 (IPP)"
        ttk.Label(input_frame, text=port_info, foreground="gray").grid(
            row=1, column=0, columnspan=6, sticky="w", pady=(5, 0)
        )

        # === Button Section ===
        button_frame = ttk.Frame(main_frame)
        button_frame.grid(row=1, column=0, sticky="ew", pady=(0, 10))

        self.scan_button = ttk.Button(
            button_frame, text="Start Scan", command=self._toggle_scan, width=15
        )
        self.scan_button.pack(side="left", padx=(0, 10))

        self.clear_button = ttk.Button(
            button_frame, text="Clear Results", command=self._clear_results, width=15
        )
        self.clear_button.pack(side="left", padx=(0, 10))

        self.copy_button = ttk.Button(
            button_frame, text="Copy Selected IP", command=self._copy_selected_ip, width=15
        )
        self.copy_button.pack(side="left", padx=(0, 10))

        self.copy_all_button = ttk.Button(
            button_frame, text="Copy All IPs", command=self._copy_all_ips, width=15
        )
        self.copy_all_button.pack(side="left")

        # === Results Section ===
        results_frame = ttk.LabelFrame(main_frame, text="Discovered Printers", padding="10")
        results_frame.grid(row=2, column=0, sticky="nsew", pady=(0, 10))
        results_frame.columnconfigure(0, weight=1)
        results_frame.rowconfigure(0, weight=1)

        # Treeview for results
        columns = ("ip", "hostname", "ports", "protocols")
        self.tree = ttk.Treeview(results_frame, columns=columns, show="headings", selectmode="extended")

        self.tree.heading("ip", text="IP Address", anchor="w")
        self.tree.heading("hostname", text="Hostname", anchor="w")
        self.tree.heading("ports", text="Open Ports", anchor="w")
        self.tree.heading("protocols", text="Protocols", anchor="w")

        self.tree.column("ip", width=120, minwidth=100)
        self.tree.column("hostname", width=200, minwidth=150)
        self.tree.column("ports", width=100, minwidth=80)
        self.tree.column("protocols", width=200, minwidth=150)

        # Scrollbars
        y_scroll = ttk.Scrollbar(results_frame, orient="vertical", command=self.tree.yview)
        x_scroll = ttk.Scrollbar(results_frame, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=y_scroll.set, xscrollcommand=x_scroll.set)

        self.tree.grid(row=0, column=0, sticky="nsew")
        y_scroll.grid(row=0, column=1, sticky="ns")
        x_scroll.grid(row=1, column=0, sticky="ew")

        # === Status Section ===
        status_frame = ttk.Frame(main_frame)
        status_frame.grid(row=3, column=0, sticky="ew")
        status_frame.columnconfigure(0, weight=1)

        # Progress bar
        self.progress_var = tk.DoubleVar(value=0)
        self.progress_bar = ttk.Progressbar(
            status_frame, variable=self.progress_var, maximum=100, mode="determinate"
        )
        self.progress_bar.grid(row=0, column=0, sticky="ew", pady=(0, 5))

        # Status label
        self.status_var = tk.StringVar(value="Ready to scan")
        self.status_label = ttk.Label(status_frame, textvariable=self.status_var)
        self.status_label.grid(row=1, column=0, sticky="w")

        # Results count label
        self.count_var = tk.StringVar(value="Printers found: 0")
        self.count_label = ttk.Label(status_frame, textvariable=self.count_var)
        self.count_label.grid(row=1, column=0, sticky="e")

    def _bind_events(self):
        """Bind keyboard and other events."""
        self.root.bind('<Return>', lambda e: self._toggle_scan())
        self.root.bind('<Escape>', lambda e: self._stop_scan())
        self.tree.bind('<Double-1>', lambda e: self._copy_selected_ip())
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    def _validate_inputs(self) -> tuple[str, float, int]:
        """Validate and return input values."""
        subnet = self.subnet_var.get().strip()
        if not subnet:
            raise ValueError("Please enter a subnet address")

        # Validate subnet format
        try:
            ipaddress.ip_network(subnet, strict=False)
        except ValueError:
            raise ValueError("Invalid subnet format. Use CIDR notation (e.g., 192.168.1.0/24)")

        try:
            timeout = float(self.timeout_var.get())
            if timeout <= 0 or timeout > 10:
                raise ValueError("Timeout must be between 0 and 10 seconds")
        except ValueError:
            raise ValueError("Invalid timeout value")

        try:
            threads = int(self.threads_var.get())
            if threads < 1 or threads > 200:
                raise ValueError("Threads must be between 1 and 200")
        except ValueError:
            raise ValueError("Invalid thread count")

        return subnet, timeout, threads

    def _toggle_scan(self):
        """Start or stop the scan based on current state."""
        if self.is_scanning:
            self._stop_scan()
        else:
            self._start_scan()

    def _start_scan(self):
        """Start the network scan."""
        try:
            subnet, timeout, threads = self._validate_inputs()
        except ValueError as e:
            messagebox.showerror("Input Error", str(e))
            return

        self.is_scanning = True
        self.scan_button.configure(text="Stop Scan")
        self.clear_button.configure(state="disabled")
        self.subnet_entry.configure(state="disabled")
        self.timeout_entry.configure(state="disabled")
        self.threads_entry.configure(state="disabled")

        self.scanner = PrinterScanner(timeout=timeout)
        self.scanner.reset()

        self.status_var.set(f"Scanning {subnet}...")
        self.progress_var.set(0)

        # Run scan in background thread
        self.scan_thread = threading.Thread(
            target=self._run_scan,
            args=(subnet, threads),
            daemon=True
        )
        self.scan_thread.start()

    def _run_scan(self, subnet: str, threads: int):
        """Execute the scan in a background thread."""
        def progress_callback(current, total, result):
            # Schedule UI update on main thread
            self.root.after(0, self._update_progress, current, total, result)

        try:
            for result in self.scanner.scan_subnet(subnet, progress_callback, threads):
                if result:
                    self.results.append(result)
        except ValueError as e:
            self.root.after(0, lambda: messagebox.showerror("Scan Error", str(e)))
        finally:
            self.root.after(0, self._scan_complete)

    def _update_progress(self, current: int, total: int, result: Optional[PrinterResult]):
        """Update progress bar and add results to table."""
        progress = (current / total) * 100 if total > 0 else 0
        self.progress_var.set(progress)
        self.status_var.set(f"Scanning... {current}/{total} hosts checked")

        if result:
            self._add_result_to_tree(result)
            self.count_var.set(f"Printers found: {len(self.results)}")

    def _add_result_to_tree(self, result: PrinterResult):
        """Add a printer result to the treeview."""
        ports_str = ", ".join(str(p) for p in result.ports)
        protocols = ", ".join(
            PrinterScanner.PRINTER_PORTS[p] for p in result.ports
        )
        self.tree.insert("", "end", values=(
            result.ip,
            result.hostname,
            ports_str,
            protocols
        ))

    def _scan_complete(self):
        """Handle scan completion."""
        self.is_scanning = False
        self.scan_button.configure(text="Start Scan")
        self.clear_button.configure(state="normal")
        self.subnet_entry.configure(state="normal")
        self.timeout_entry.configure(state="normal")
        self.threads_entry.configure(state="normal")

        self.progress_var.set(100)
        count = len(self.results)
        self.status_var.set(f"Scan complete. Found {count} printer(s)")

    def _stop_scan(self):
        """Stop the current scan."""
        if self.is_scanning:
            self.scanner.stop()
            self.status_var.set("Stopping scan...")

    def _clear_results(self):
        """Clear all results from the table."""
        for item in self.tree.get_children():
            self.tree.delete(item)
        self.results.clear()
        self.count_var.set("Printers found: 0")
        self.progress_var.set(0)
        self.status_var.set("Ready to scan")

    def _copy_selected_ip(self):
        """Copy selected IP address(es) to clipboard."""
        selection = self.tree.selection()
        if not selection:
            messagebox.showinfo("No Selection", "Please select a printer from the list")
            return

        ips = []
        for item in selection:
            values = self.tree.item(item, "values")
            if values:
                ips.append(values[0])

        if ips:
            self.root.clipboard_clear()
            self.root.clipboard_append("\n".join(ips))
            self.status_var.set(f"Copied {len(ips)} IP(s) to clipboard")

    def _copy_all_ips(self):
        """Copy all discovered IP addresses to clipboard."""
        if not self.results:
            messagebox.showinfo("No Results", "No printers have been discovered yet")
            return

        ips = [r.ip for r in self.results]
        self.root.clipboard_clear()
        self.root.clipboard_append("\n".join(ips))
        self.status_var.set(f"Copied {len(ips)} IP(s) to clipboard")

    def _on_close(self):
        """Handle application close."""
        if self.is_scanning:
            self.scanner.stop()
        self.root.destroy()


def main():
    """Application entry point."""
    root = tk.Tk()
    app = PrinterScannerApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()

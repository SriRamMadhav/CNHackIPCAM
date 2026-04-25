#!/usr/bin/env python3
"""
Hidden IP Camera Detector
Detects IP cameras connected to a local Wi-Fi network using Nmap.
Author: Your Name
"""

import subprocess
import sys
import os
import argparse
from datetime import datetime


CAMERA_PORTS = [80, 554, 8080, 8554, 443, 37777]

CAMERA_MAC_PREFIXES = [
    "00:12:17",  # Hikvision
    "4C:11:BF",  # Hikvision
    "8C:E7:48",  # Dahua
    "EC:71:DB",  # Dahua
    "00:23:63",  # Axis
    "AC:CC:8E",  # Reolink
    "DC:44:6D",  # Amcrest
]


def check_nmap_installed():
    """Check if Nmap is installed on the system."""
    try:
        result = subprocess.run(["nmap", "--version"], capture_output=True, text=True)
        if result.returncode == 0:
            version_line = result.stdout.split("\n")[0]
            print(f"[+] Nmap found: {version_line}")
            return True
    except FileNotFoundError:
        pass
    print("[-] Nmap is not installed. Please install it first:")
    print("    sudo apt install nmap   (Debian/Kali/Ubuntu)")
    return False


def check_root():
    """Check if script is run with root/sudo privileges."""
    if os.geteuid() != 0:
        print("[!] Warning: Running without root privileges.")
        print("    For best results, run with: sudo python3 camera_detector.py")
        return False
    return True


def get_local_network():
    """Auto-detect the local network subnet."""
    try:
        result = subprocess.run(
            ["ip", "route"],
            capture_output=True,
            text=True
        )
        for line in result.stdout.split("\n"):
            if "src" in line and "kernel" in line:
                parts = line.split()
                # Find network like 192.168.1.0/24
                for part in parts:
                    if "/" in part and not part.startswith("default"):
                        return part
    except Exception:
        pass
    return None


def run_nmap_scan(target, ports, verbose=False):
    """
    Run an Nmap scan on the target network for specified ports.
    
    Args:
        target (str): Target IP or subnet (e.g., 192.168.1.0/24)
        ports (list): List of ports to scan
        verbose (bool): Enable verbose output
    
    Returns:
        str: Raw Nmap output
    """
    port_str = ",".join(map(str, ports))
    
    cmd = [
        "nmap",
        "-p", port_str,
        "-sV",           # Service/version detection
        "--open",        # Only show open ports
        "-T4",           # Faster timing template
        "--script", "http-title,rtsp-url-brute",
        target
    ]
    
    if verbose:
        cmd.append("-v")

    print(f"\n[*] Running scan: nmap -p {port_str} {target}")
    print(f"[*] Scan started at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("[*] This may take a few minutes...\n")

    try:
        result = subprocess.run(cmd, capture_output=True, text=True)
        return result.stdout
    except Exception as e:
        print(f"[-] Error running Nmap: {e}")
        return None


def parse_nmap_output(output):
    """
    Parse Nmap output to extract potential camera devices.
    
    Args:
        output (str): Raw Nmap output string
    
    Returns:
        list: List of dicts containing detected device info
    """
    devices = []
    current_device = None

    for line in output.split("\n"):
        line = line.strip()

        # Detect new host
        if line.startswith("Nmap scan report for"):
            if current_device and current_device.get("open_ports"):
                devices.append(current_device)
            ip = line.split()[-1].strip("()")
            hostname = ""
            if "(" in line:
                hostname = line.split("(")[0].replace("Nmap scan report for", "").strip()
                ip = line.split("(")[1].strip(")")
            current_device = {
                "ip": ip,
                "hostname": hostname,
                "open_ports": [],
                "services": [],
                "mac": "",
                "vendor": ""
            }

        # Detect open ports
        elif current_device and "/tcp" in line and "open" in line:
            parts = line.split()
            port = parts[0].split("/")[0]
            service = parts[2] if len(parts) > 2 else "unknown"
            version = " ".join(parts[3:]) if len(parts) > 3 else ""
            current_device["open_ports"].append(int(port))
            current_device["services"].append(f"{port}/tcp - {service} {version}".strip())

        # Detect MAC address
        elif current_device and line.startswith("MAC Address:"):
            parts = line.split()
            current_device["mac"] = parts[2]
            current_device["vendor"] = " ".join(parts[3:]).strip("()")

    # Append last device
    if current_device and current_device.get("open_ports"):
        devices.append(current_device)

    return devices


def is_likely_camera(device):
    """
    Heuristic check to determine if a device is likely an IP camera.
    
    Args:
        device (dict): Device info dict
    
    Returns:
        tuple: (bool, reason string)
    """
    reasons = []
    camera_port_set = {554, 8554}  # RTSP ports strongly indicate cameras
    
    open_ports = set(device.get("open_ports", []))

    if open_ports & camera_port_set:
        reasons.append("RTSP port (554/8554) open — common for IP camera streams")

    vendor = device.get("vendor", "").lower()
    camera_vendors = ["hikvision", "dahua", "axis", "reolink", "amcrest", "foscam",
                      "hanwha", "bosch", "vivotek", "uniview"]
    for v in camera_vendors:
        if v in vendor:
            reasons.append(f"Known camera vendor detected: {vendor}")
            break

    mac_prefix = device.get("mac", "")[:8].upper()
    if mac_prefix in CAMERA_MAC_PREFIXES:
        reasons.append(f"MAC prefix {mac_prefix} matches known camera manufacturer")

    services_str = " ".join(device.get("services", [])).lower()
    if any(kw in services_str for kw in ["rtsp", "camera", "ipcam", "dvr", "nvr", "onvif"]):
        reasons.append("Camera-related service keyword found in banner")

    return (bool(reasons), reasons)


def print_results(devices, output_file=None):
    """
    Print and optionally save scan results.
    
    Args:
        devices (list): List of detected device dicts
        output_file (str): Optional file path to save results
    """
    header = "\n" + "="*60
    header += "\n   SCAN RESULTS — POTENTIAL IP CAMERAS DETECTED"
    header += "\n" + "="*60

    print(header)

    if not devices:
        print("\n[+] No devices with open camera ports found on the network.")
        return

    camera_count = 0
    report_lines = [header]

    for device in devices:
        is_cam, reasons = is_likely_camera(device)
        label = "⚠️  LIKELY CAMERA" if is_cam else "   DEVICE"

        line = f"\n{label}"
        line += f"\n  IP Address : {device['ip']}"
        if device.get("hostname"):
            line += f"\n  Hostname   : {device['hostname']}"
        if device.get("mac"):
            line += f"\n  MAC Address: {device['mac']} ({device.get('vendor', 'Unknown')})"
        line += f"\n  Open Ports : {', '.join(map(str, device['open_ports']))}"
        line += f"\n  Services   :"
        for svc in device["services"]:
            line += f"\n    - {svc}"
        if reasons:
            line += f"\n  Indicators :"
            for r in reasons:
                line += f"\n    ✓ {r}"
            camera_count += 1
        line += "\n" + "-"*60

        print(line)
        report_lines.append(line)

    summary = f"\n[*] Scan Complete. {len(devices)} device(s) found. {camera_count} likely IP camera(s) detected."
    print(summary)
    report_lines.append(summary)

    if output_file:
        try:
            with open(output_file, "w") as f:
                f.write("\n".join(report_lines))
            print(f"[+] Report saved to: {output_file}")
        except IOError as e:
            print(f"[-] Could not save report: {e}")


def main():
    parser = argparse.ArgumentParser(
        description="Hidden IP Camera Detector using Nmap",
        formatter_class=argparse.RawTextHelpFormatter,
        epilog="""
Examples:
  sudo python3 camera_detector.py
  sudo python3 camera_detector.py -t 192.168.1.0/24
  sudo python3 camera_detector.py -t 192.168.0.0/24 -o report.txt
  sudo python3 camera_detector.py -t 10.0.0.1-50 --verbose
        """
    )
    parser.add_argument(
        "-t", "--target",
        help="Target subnet or IP range (e.g., 192.168.1.0/24). Auto-detects if not provided.",
        default=None
    )
    parser.add_argument(
        "-p", "--ports",
        help="Comma-separated ports to scan (default: 80,443,554,8080,8554,37777)",
        default=None
    )
    parser.add_argument(
        "-o", "--output",
        help="Save report to a file (e.g., report.txt)",
        default=None
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable verbose Nmap output"
    )

    args = parser.parse_args()

    print("="*60)
    print("   HIDDEN IP CAMERA DETECTOR")
    print("   Using Kali Linux + Nmap")
    print("="*60)

    if not check_nmap_installed():
        sys.exit(1)

    check_root()

    # Resolve target
    target = args.target
    if not target:
        print("\n[*] Auto-detecting local network...")
        target = get_local_network()
        if target:
            print(f"[+] Detected network: {target}")
        else:
            print("[-] Could not auto-detect network. Please specify with -t flag.")
            sys.exit(1)

    # Resolve ports
    ports = CAMERA_PORTS
    if args.ports:
        try:
            ports = [int(p.strip()) for p in args.ports.split(",")]
        except ValueError:
            print("[-] Invalid port list. Use comma-separated integers.")
            sys.exit(1)

    # Run scan
    raw_output = run_nmap_scan(target, ports, verbose=args.verbose)

    if not raw_output:
        print("[-] Scan failed or returned no output.")
        sys.exit(1)

    # Parse and display results
    devices = parse_nmap_output(raw_output)
    print_results(devices, output_file=args.output)


if __name__ == "__main__":
    main()

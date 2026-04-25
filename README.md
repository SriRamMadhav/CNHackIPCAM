# 🔍 Hidden IP Camera Detector using Kali Linux

A cybersecurity tool to detect hidden IP cameras connected to a local Wi-Fi network using **Nmap**. Built as part of a Computer Networks Hackathon project.

---

## 📌 Problem Statement

Hidden surveillance cameras can be secretly installed in:
- Hostels and PGs
- Office spaces
- Rental rooms and Airbnbs

Most users are unaware of unknown devices silently connected to their network. This tool helps identify them.

---

## 🎯 Objectives

- Detect IP cameras connected to a local Wi-Fi network
- Identify suspicious devices using network scanning
- Improve user awareness and privacy protection

---

## 🛠️ Tools & Technologies

| Tool | Purpose |
|------|---------|
| **Kali Linux** | Cybersecurity operating system |
| **Nmap** | Network scanning and port detection |
| **Python 3** | Script automation and output parsing |

---

## ⚙️ How It Works

1. **Scan** the local network using Nmap
2. **Identify** all active devices on the subnet
3. **Check** common IP camera ports: `80`, `443`, `554`, `8080`, `8554`, `37777`
4. **Analyze** open ports, MAC addresses, and service banners
5. **Flag** devices that are likely IP cameras

### Detection Indicators
- RTSP port (`554` / `8554`) open — used for live video streaming
- Known camera vendor MAC prefix (Hikvision, Dahua, Axis, etc.)
- Service banners containing keywords like `rtsp`, `camera`, `onvif`, `dvr`

---

## 🚀 Installation & Usage

### Prerequisites

```bash
# Update system
sudo apt update

# Install Nmap (pre-installed on Kali Linux)
sudo apt install nmap

# Install Python 3 (pre-installed on Kali Linux)
sudo apt install python3
```

### Clone the Repository

```bash
git clone https://github.com/YOUR_USERNAME/hidden-camera-detector.git
cd hidden-camera-detector
```

### Run the Tool

```bash
# Auto-detect network and scan
sudo python3 camera_detector.py

# Specify a target subnet
sudo python3 camera_detector.py -t 192.168.1.0/24

# Save results to a report file
sudo python3 camera_detector.py -t 192.168.1.0/24 -o report.txt

# Verbose mode
sudo python3 camera_detector.py -t 192.168.1.0/24 --verbose

# Custom ports
sudo python3 camera_detector.py -t 192.168.1.0/24 -p 80,554,8080,8554
```

### Command-Line Arguments

| Argument | Description |
|----------|-------------|
| `-t`, `--target` | Target subnet (e.g., `192.168.1.0/24`). Auto-detects if not given. |
| `-p`, `--ports` | Comma-separated ports to scan |
| `-o`, `--output` | Save report to a `.txt` file |
| `-v`, `--verbose` | Enable verbose Nmap output |

---

## 📊 Sample Output

```
============================================================
   HIDDEN IP CAMERA DETECTOR
   Using Kali Linux + Nmap
============================================================
[+] Nmap found: Nmap version 7.94
[*] Auto-detecting local network...
[+] Detected network: 192.168.1.0/24
[*] Running scan: nmap -p 80,443,554,8080,8554,37777 192.168.1.0/24
[*] Scan started at: 2025-04-25 10:30:00
[*] This may take a few minutes...

============================================================
   SCAN RESULTS — POTENTIAL IP CAMERAS DETECTED
============================================================

⚠️  LIKELY CAMERA
  IP Address : 192.168.1.108
  MAC Address: 4C:11:BF:XX:XX:XX (Hikvision)
  Open Ports : 80, 554, 8080
  Services   :
    - 80/tcp  - http  Hikvision IP Camera
    - 554/tcp - rtsp
  Indicators :
    ✓ RTSP port (554/8554) open — common for IP camera streams
    ✓ Known camera vendor detected: hikvision
------------------------------------------------------------

[*] Scan Complete. 1 device(s) found. 1 likely IP camera(s) detected.
```

---

## 📁 Project Structure

```
hidden-camera-detector/
├── camera_detector.py      # Main detection script
├── requirements.txt        # Python dependencies
├── README.md               # Project documentation
├── LICENSE                 # MIT License
└── sample_output.txt       # Example scan output
```

---

## ⚠️ Legal Disclaimer

> **This tool is intended for ethical and educational use only.**
> Only scan networks you own or have explicit permission to scan.
> Unauthorized network scanning may be illegal in your jurisdiction.
> The authors are not responsible for any misuse of this tool.

---

## 🔮 Future Improvements

- [ ] GUI-based interface using Tkinter or Flask
- [ ] Email/SMS alert when a suspicious device is detected
- [ ] ONVIF protocol integration for deeper camera fingerprinting
- [ ] Continuous monitoring mode (auto-scan every N minutes)
- [ ] Export results to PDF or CSV

---

## 👥 Team

Built as part of a **Computer Networks Hackathon** project.

---

## 📄 License

This project is licensed under the [MIT License](LICENSE).

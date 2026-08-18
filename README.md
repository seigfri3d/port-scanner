# 🔍 Python TCP Port Scanner

A fast, multithreaded TCP port scanner written in Python 3. Designed for educational purposes, security testing, and networking portfolio projects, this tool allows for customizable target resolution, concurrent scanning via thread pools, and basic service/banner grabbing.

---

## ✨ Features

* **⚡ Multithreaded Scanning**: Utilizes `concurrent.futures.ThreadPoolExecutor` to execute fast concurrent connection checks.
* **🎯 Flexible Port Selection**: Supports individual ports (`80`), comma-separated lists (`22,80,443`), ranges (`1-1024`), or combinations (`22,80,8000-8080`).
* **🏷️ Service Lookup & Banner Grabbing**: Identifies common services and retrieves basic banners on specific ports (FTP, SSH, SMTP, etc.).
* **⏱️ Customizable Timeout & Threading**: Control the scan speed, target concurrency (1–500 threads), and socket timeout duration.
* **📊 Clean Output & Progress Tracking**: Standard output displays progress markers and a summary upon completion.

---

## 🚀 Getting Started

### Prerequisites

* **Python 3.7+**
* No third-party dependencies required (uses built-in standard library modules).

### Installation

Clone the repository to your local machine:

```bash
git clone [https://github.com/your-username/port-scanner.git](https://github.com/your-username/port-scanner.git)
cd port-scanner

# SR7 | PHP2SHELL Exploitation Lab

**CVE-2026-109618 — PHP2SHELL**

### RCE achieved ≠ full system compromise.

A practical documentation of the PHP2SHELL vulnerability, using the SAHMSEC classroom lab and its proof-of-concept scripts.

This repository is part of my cybersecurity learning journey under **SR7 — Think Like An Attacker. Build Like A Defender.**

---

## 1. About This Project

This project documents my practical work with the PHP2SHELL vulnerability in an isolated Kali Linux and Docker lab environment.

The practical exercise covers:

- Setting up the vulnerable PHP lab using Docker.
- Understanding the manual proof-of-concept execution.
- Running the automated Linux launcher.
- Observing the heap and PHP library address discovery stages.
- Verifying the proof file created inside the local lab.

The purpose of this repository is to document the lab workflow and preserve the relevant SAHMSEC scripts with their original attribution.

**Important:** This repository is not a standalone vulnerable lab. The complete Docker environment and supporting configuration files are maintained in the original SAHMSEC repository.

## 2. Repository Structure

This repository intentionally contains only three files:

```text
SR7-PHP2SHELL-Lab/
├── README.md
├── sahmsec_poc.py
└── run-linux.sh
```

| File | Description |
|---|---|
| `README.md` | Lab documentation, setup instructions and practical results |
| `sahmsec_poc.py` | Original SAHMSEC Python proof-of-concept script |
| `run-linux.sh` | Original SAHMSEC automated Linux launcher |

**Script ownership:** `sahmsec_poc.py` and `run-linux.sh` are copied from the original SAHMSEC project. They are not presented as scripts originally written by SR7.

## 3. Original Project and References

The complete vulnerable lab environment and original scripts are available here:

- **SAHMSEC — PHP2SHELL Lab:** https://github.com/sahmsec/CVE-2026-109618-PHP2SHELL
- **Original Python PoC:** https://github.com/sahmsec/CVE-2026-109618-PHP2SHELL/blob/main/sahmsec_poc.py
- **Original Linux Launcher:** https://github.com/sahmsec/CVE-2026-109618-PHP2SHELL/blob/main/run-linux.sh
- **Original vulnerability research and PoC reference:** https://github.com/eness/php2shell-CVE-2026-109618-CVE-2026-109619-PoC

The SAHMSEC project acknowledges the technical reference to the public PoC by `eness`. Credit for the original vulnerability research and exploit technique remains with the respective original author.

## 4. Lab Environment

| Component | Environment |
|---|---|
| Operating System | Kali Linux |
| Container Platform | Docker |
| Container Management | Docker Compose V2 |
| Language | Python 3 |
| Target | Local Docker-based vulnerable PHP application |
| Target URL | `http://127.0.0.1:8088` |

## 5. Lab Setup

To run the practical exercise, use the **complete original SAHMSEC repository**. The Docker Compose configuration and supporting lab files are not included in this SR7 repository.

### 5.1 Install Required Packages

```bash
sudo apt update
sudo apt install -y docker.io python3 git curl
```

### 5.2 Start Docker

```bash
sudo systemctl enable --now docker
```

### 5.3 Install Docker Compose V2

For an x86_64 Kali Linux system:

```bash
sudo mkdir -p /usr/local/lib/docker/cli-plugins

sudo curl -SL https://github.com/docker/compose/releases/latest/download/docker-compose-linux-x86_64 \
-o /usr/local/lib/docker/cli-plugins/docker-compose

sudo chmod +x /usr/local/lib/docker/cli-plugins/docker-compose
```

### 5.4 Verify the Installation

```bash
docker --version
docker compose version
python3 --version
```

### 5.5 Allow Your User to Run Docker (Optional)

If you want to use Docker without `sudo`:

```bash
sudo usermod -aG docker $USER
```

Log out and log back in for the group change to take effect.

### 5.6 Clone the Original Lab Repository

```bash
git clone https://github.com/sahmsec/CVE-2026-109618-PHP2SHELL.git

cd CVE-2026-109618-PHP2SHELL
```

The original repository contains the Docker Compose configuration and all supporting files required to run the lab.

### 5.7 Start the Vulnerable Lab

```bash
docker compose up -d
```

Open the following URL in your browser:

http://127.0.0.1:8088/status.php

The page should display:

```text
Waiting for a page change
```

This indicates that the lab status page is available.

## 6. Proof-of-Concept Execution

Both execution methods below should be performed from the complete original SAHMSEC lab directory.

### 6.1 Manual Execution — `sahmsec_poc.py`

First, ensure that the Docker lab is running:

```bash
docker compose up -d
```

Run the Python PoC:

```bash
python3 sahmsec_poc.py --target 127.0.0.1
```

The script attempts to identify the required memory addresses and send the proof request to the local target.

### 6.2 Automated Execution — `run-linux.sh`

The Linux launcher automates the lab preparation and PoC execution process.

Make the script executable:

```bash
chmod +x run-linux.sh
```

Execute the launcher:

```bash
./run-linux.sh
```

The launcher performs several tasks, including:

1. Starts the Docker-based lab.
2. Removes any stale proof file from a previous run.
3. Verifies the expected PHP version (`8.4.26`).
4. Retrieves the required `zif_system` and `zval_ptr_dtor` offsets from `libphp.so`.
5. Displays the lab status page and attempts to open it in a browser.
6. Waits for user input before proceeding.
7. Executes the Python PoC with the required offsets.

**Note:** The automated launcher also depends on the complete original lab directory and its supporting Docker files. The two scripts in this SR7 repository are not independently executable as a complete lab.

## 7. My Practical Result

During manual execution, the first heap discovery attempt did not succeed. The script then retried with another layout and successfully completed the proof request.

### Terminal Output

```text
┌──(root㉿kali)-[~/Desktop/CVE-2026-109618-PHP2SHELL]
└─# python3 sahmsec_poc.py --target 127.0.0.1
SAHMSEC target: http://127.0.0.1:8088/index.php
Fixed command: cp /a /u/p.php
[*] rotating the lab PHP worker
[*] stage 1: looking for the PHP heap address (attempt 1/1)
[*] stage 1 response: <no response>; PHPSESSID bytes=0
[-] heap cookie missing or shorter than 1000 bytes
[-] heap leak missed (attempt 1/1)
[-] heap address was not found in this layout
[*] heap layout did not line up; restarting the local lab (2/15)
[*] rotating the lab PHP worker
[*] stage 1: looking for the PHP heap address (attempt 1/1)
[*] stage 1 response: HTTP/1.1 200 OK; PHPSESSID bytes=4096
[+] heap address: 0x7f7daf000000
[*] rotating the lab PHP worker
[*] stage 2: looking for the PHP library address (attempt 1/2)
[*] stage 2 response: HTTP/1.1 200 OK; PHPSESSID bytes=16
[+] PHP library address: 0x7f7db0cb6000
[*] rotating the lab PHP worker
[*] stage 3: sending the fixed proof request
[+] proof: created http://127.0.0.1:8088/uploads/p.php
```

### Result Verification

The PoC reported that it created the proof file at:

http://127.0.0.1:8088/uploads/p.php

The result was observed inside the local Docker lab environment.

**Practical observation:** The initial heap discovery attempt failed, but the subsequent retry successfully identified the required addresses and reached the proof-creation stage.

## 8. Lab Reset and Cleanup

To stop the lab containers:

```bash
docker compose down
```

To start the lab again:

```bash
docker compose up -d
```

## 9. Key Learning Outcomes

Through this practical exercise, I explored:

- Setting up and managing a vulnerable application using Docker.
- Understanding the role of PHP heap and library address discovery in the PoC workflow.
- Executing a Python-based proof of concept manually.
- Understanding an automated Linux launcher and its execution stages.
- Observing how retries can affect exploit reliability in a controlled lab.
- Verifying the reported proof-file creation inside a local environment.

## 10. Safety and Responsible Use

This exercise was performed against a locally hosted, intentionally vulnerable Docker lab.

Use the PoC scripts only in environments where you have explicit permission to conduct security testing. Do not run them against public, production or third-party systems without authorisation.

## 11. Attribution and Licence

The files `sahmsec_poc.py` and `run-linux.sh` are redistributed from the original SAHMSEC project under its MIT License.

Original project: https://github.com/sahmsec/CVE-2026-109618-PHP2SHELL

The MIT copyright and permission notice is reproduced below:

```text
MIT License

Copyright (c) 2026 SAHMSEC

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

**SR7 | Think Like An Attacker. Build Like A Defender.**

GitHub: https://github.com/SR-Chowdhury

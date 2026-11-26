# SR7 | PHP2SHELL Exploitation Lab

> Hands-on security research and local lab documentation by **SR7**.

This repository documents my practical PHP2SHELL lab exercise using Kali Linux and Docker. I practised two ways of running the local exercise: starting the Docker lab and invoking the PoC manually, and using the project's Linux launcher to automate the setup and execution flow.

**This is a lab write-up, not an original exploit implementation.** The PoC, launcher and underlying research belong to the original project author. This repository records my own lab practice, observations and learning notes.

## Lab Overview

| Item | Details |
|---|---|
| Project | PHP2SHELL |
| Research / PoC author | Sahmsec |
| CVE reference | CVE-2026-109618 |
| Operator environment | Kali Linux |
| Lab deployment | Docker / Docker Compose |
| Target used in this exercise | Local lab at `127.0.0.1:8088` |
| Observed result | The PoC reported creation of a proof page inside the local lab |

## Original Research and Credits

- **Original repository:** https://github.com/sahmsec/CVE-2026-109618-PHP2SHELL
- The vulnerability research, PoC implementation and launcher are credited to Sahmsec.
- This repository does not claim authorship of the original exploit or reproduce its implementation.

## Lab Environment

The exercise was run from Kali Linux against the Docker-based lab supplied by the original project. The target uses the loopback address:

```text
http://127.0.0.1:8088
```

`127.0.0.1` refers to the local machine. All testing documented here was intended for the isolated local lab, not a third-party website.

## Method 1 — Manual Lab Setup and PoC Execution

This method makes the individual steps visible: start the Docker target, check its status page, and then invoke the PoC yourself.

1. Clone the original lab repository and enter its directory (skip this if you have already cloned it):

   ```bash
   git clone https://github.com/sahmsec/CVE-2026-109618-PHP2SHELL.git
   cd CVE-2026-109618-PHP2SHELL
   ```

2. Start the local Docker lab:

   ```bash
   docker compose up -d
   ```

3. Check the lab status page in a browser:

   ```text
   http://127.0.0.1:8088/status.php
   ```

4. Run the original PoC against the local target:

   ```bash
   python3 sahmsec_poc.py --target 127.0.0.1
   ```

5. When the lab reports that the proof page has been created, verify it locally:

   ```text
   http://127.0.0.1:8088/uploads/p.php
   ```

6. Stop and reset the lab when finished:

   ```bash
   docker compose down
   ```

The commands above follow the manual workflow documented by the original project. The PoC itself is supplied by the original author; it was not written by me.

## Method 2 — Automated Linux Launcher

The original project also provides `run-linux.sh`. The launcher streamlines the lab startup and PoC workflow. According to the original project instructions, it starts the target, displays the status page URL, opens the page when a browser is available, and pauses before sending the PoC. Press Enter when prompted to continue.

From the cloned project directory, run:

```bash
chmod +x run-linux.sh
./run-linux.sh
```

The launcher uses the same local lab. The PoC handles heap-layout retries for the local target, so the launcher can complete the normal flow without manually restarting the lab after a missed heap layout.

To stop and reset the environment after testing:

```bash
docker compose down
```

**Important distinction:** the automated method is the original project's launcher. My contribution here is documenting and practising the workflow, not developing the launcher or exploit code.

## Observed Terminal Output

The following is the terminal output captured during my lab run using the PoC command:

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

### Result and Observations

- The first heap-layout attempt did not return the expected cookie data, so that attempt failed.
- On the next lab iteration, the PoC obtained a PHP heap address.
- The PoC then obtained a PHP library address.
- It sent the proof request and reported that the proof page was created.
- The final local proof URL shown in the output was:

  ```text
  http://127.0.0.1:8088/uploads/p.php
  ```

This records the output from this specific run. It does not mean every attempt or every environment will produce the same result. The URL is local to the lab and is not a public website.

## What I Learned

- How to start, inspect and stop a Docker-based security lab from Kali Linux.
- The difference between manually starting the lab and using a launcher script.
- How to run a researcher-provided PoC against a local target.
- How to read a multi-stage tool output and distinguish a failed attempt from a later successful attempt.
- At a high level, why the PoC attempts to identify PHP heap and library addresses before sending its proof request.
- Why a repeatable lab, accurate notes and clear attribution matter in security research.

## Scope and Safety

- Testing was performed against the local, intentionally prepared Docker lab.
- Only test systems you own or have explicit permission to assess.
- Do not expose the lab or generated proof page to the public internet.
- The terminal output is evidence of what the PoC reported in this lab run; it is not a guarantee of success in other environments.

## References

- [Original PHP2SHELL project and PoC by Sahmsec](https://github.com/sahmsec/CVE-2026-109618-PHP2SHELL)
- [SR7 GitHub Profile](https://github.com/SR-Chowdhury)

---

**SR7 | Think Like An Attacker. Build Like A Defender.**

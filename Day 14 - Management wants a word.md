# Day 14: Management Wants a Word — Forensic Writeup

**Category:** Forensics
**Difficulty:** Hard
**Note:** Completed on local machine

---

## 1. Initial Triage & Scope

The challenge provided a folder named `KAPE`, indicating the data was collected using the **Kroll Artifact Parser and Extractor** tool.

**Understanding the Data State:**
KAPE operates in two phases — *Targets* (collection) and *Modules* (processing). By inspecting the file tree, I observed raw binary files (`.DAT`, `.LOG`, `$MFT`) but no parsed `.csv` or `.json` reports.

> **Conclusion:** This is a raw Target collection. The data has been copied from the source with timestamps preserved, but it has not been processed by forensic parsers yet — manual analysis required.

**Reconnaissance:**
Using `eza -T` (or `tree`) to map the directory structure revealed:

- **Suspicious artifact:** `C/Users/vera/Documents/backup` — a 105MB file with no extension, suggesting an encrypted container.
- **User activity:** `C/Users/vera/AppData/Local/Google/Chrome For Testing/` indicates active browser usage.

---

## 2. Artifact Analysis

Goal: determine the purpose of the `backup` file. Hypothesis — if the user encrypted a file, the password may be saved in her browser.

### Step A — Browser History

Queried the Chrome History SQLite database to identify visited sites:

```bash
sqlite3 "C/Users/vera/AppData/Local/Google/Chrome For Testing/User Data/Default/History" \
"SELECT url, title FROM urls ORDER BY last_visit_time DESC LIMIT 10;"
```

**Finding:** The user frequently visited `http://bytelotus.thm:8080/`, labeled as the *"SecureVault Portal."*

> History reveals *where* the user went — not credentials. Those live in a separate file, `Login Data`.

### Step B — Locating DPAPI Artifacts

To access saved passwords in `Login Data`, Windows DPAPI (Data Protection API) needed to be bypassed. Located the necessary keys at:

```
C/Users/vera/AppData/Roaming/Microsoft/Protect/S-1-5-21-2529683458-431225740-1723070931-1000/
```

| Artifact | Value |
|---|---|
| SID | `S-1-5-21-2529683458-431225740-1723070931-1000` |
| MasterKey | `c90719ef-5b98-474e-b934-136d606a702a` |

---

## 3. Credential Recovery: The Decryption Chain

With only raw hives available, `pypykatz` was used for offline password recovery and DPAPI decryption.

### Phase 1 — Extracting the Windows Password

Parsed the registry hives for the auto-logon secret:

```bash
pypykatz registry C/Windows/System32/config/SYSTEM \
--sam C/Windows/System32/config/SAM \
--security C/Windows/System32/config/SECURITY
```

**Result:** Found `DefaultPassword` in LSA Secrets: `minivera`

### Phase 2 — The DPAPI Chain

With the Windows password (`minivera`) and the SID, the three-step decryption process was executed:

**1. Generate Prekey** — derive the encryption key from the password and SID:

```bash
pypykatz dpapi prekey password \
'S-1-5-21-2529683458-431225740-1723070931-1000' 'minivera' -o prekeys.txt
```

**2. Decrypt MasterKey** — unlock the user's MasterKey file:

```bash
pypykatz dpapi masterkey \
'C/Users/vera/AppData/Roaming/Microsoft/Protect/S-1-5-21-2529683458-431225740-1723070931-1000/c90719ef-5b98-474e-b934-136d606a702a' \
prekeys.txt -o masterkeys.json
```

**3. Decrypt Chrome Credentials** — use the unlocked MasterKey to read `Login Data`:

```bash
pypykatz dpapi chrome masterkeys.json "C/.../Local State" --logindata "C/.../Login Data"
```

**Result:** Plaintext password for the "SecureVault": `Wh4t1sV3raD0inG0nTh1sH0st`

---

## 4. Final Access & Flag Retrieval

The hint `1.26.29` in the challenge description, found in the Story of @0xMia, corresponds to the **VeraCrypt** version. Used `cryptsetup` (native to modern Linux clients) to mount the `backup` file.

```bash
# 1. Create mount point
sudo mkdir -p /mnt/secret

# 2. Open the VeraCrypt container
sudo cryptsetup open --type tcrypt --veracrypt "C/Users/vera/Documents/backup" vc_secret
# (Entered password: Wh4t1sV3raD0inG0nTh1sH0st)

# 3. Mount the decrypted volume
sudo mount /dev/mapper/vc_secret /mnt/secret
```

**Flag Acquisition:** Navigated to `/mnt/secret/secret_financial_documents/` and opened `important_invoice_byte_lotus.pdf` to retrieve the flag.

> **Note:** The PDF used square brackets `[]`, but the submission format required curly braces `{}`.

**Cleanup:**

```bash
sudo umount /mnt/secret
sudo cryptsetup close vc_secret
```

---

## Key Conclusions & Takeaways

First deep dive into Windows forensics — several critical concepts became clear:

### Raw vs. Processed Data
Not all "forensic folders" are ready to read. Recognizing the difference between raw artifacts (binary hives, `$MFT`) and processed output (CSVs, JSON) is the first step. If parsed text files aren't present, be prepared to parse them yourself.

### The DPAPI Dependency Chain
Windows protects user secrets (like browser passwords) using DPAPI, tied to the user's login password.

**The chain:** you cannot decrypt browser passwords directly. You must first find the Windows password (often in Registry LSA secrets or via hash cracking), use it to unlock the MasterKey, then use the MasterKey to decrypt the credentials. Breaking any link stops the investigation.

### Artifact Separation
Browser forensics requires checking multiple files:
- `History` → where the user went
- `Login Data` → who they logged in as
- `Local State` → the keys to read it

Understanding this separation prevents confusion when querying SQLite databases.

### Offline Analysis Power
Tools like `pypykatz` allow complex decryption (LSA secrets, DPAPI) on a Linux machine without ever booting the original Windows system — crucial for preserving evidence integrity and working in non-Windows environments.

### Attention to Detail
Small hints matter. The version number `1.26.29` identified the encryption software (VeraCrypt). The missing file extension on `backup` identified it as a container. Always investigate anomalies.

---

*This exercise reinforced that forensics is less about running a single "magic tool" and more about understanding the relationships between artifacts: how the Registry protects the Browser, and how the Browser protects the Flag.*

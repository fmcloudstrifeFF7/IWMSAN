# IWMSAN — "I Wear My Sunglasses At Night"

**A standalone Meta AI / Ray-Ban Meta smart-glasses forensic parser.**
Created by **Frank Mazzola** and **Katelyn Rogers**, with Claude.

IWMSAN points at a full file-system extraction (or an iTunes-style / UFADE backup) and recovers Meta AI app and Ray-Ban Meta glasses artifacts across **iOS and Android**, then produces a courtroom-ready HTML report, a Google Earth map, and a self-contained evidence package you can validate yourself.

> Artifact mapping is based on the research and presentations of Frank Mazzola and Katelyn Rogers — *"Meta Glasses & Meta AI App Forensics."*

---

## Screenshots

**Dashboard** — one-click analysis, iOS/Android workflow selector, tabbed results (Host Phone · Glasses & Meta AI · Permissions · Glasses Media · Examine Yourself).

![IWMSAN dashboard](docs/GUI_03_Permissions.png)

**Findings report (HTML)** — case header, host-phone identifiers, glasses artifacts, media and geolocation.

![Report summary](docs/HTML_Report_01_Summary.png)

More screenshots are in [`docs/`](docs/). Sensitive values in the sample data are redacted.

---

## What it does

- **Glasses & Meta AI artifacts** — glasses serial, model, frame/lens color, firmware, device identifier (Bluetooth MAC), linked accounts, case serial/firmware, and the user's Meta account (name / ID / email).
- **Host-phone identification** — reports *"Meta AI app data recovered from"*: Make, Model, Serial, IMEI, ICCID, IMSI, Android ID, time zone, and the signed-in Account ID (Apple ID/iCloud on iOS, Google/Gmail on Android).
- **iOS + Android, old & new app versions** — checks both legacy (SpecTacular-era) and current artifact locations, so it works on cold-case devices running older builds *and* the latest Meta AI app.
- **Android Binary XML (ABX)** decoding for modern Android / Samsung `settings` and `shared_prefs`, plus the `DEVICE_SYSTEM_INFO` / `device_case_info` protobuf artifacts.
- **Bluetooth pairing confirmation** — matches a paired address to the glasses' pairing ID, and flags the glasses' Wi-Fi AP (e.g. `RB Meta …`) in known networks.
- **Conversations & queries** — recovers the queries/messages spoken to the glasses and Meta AI replies, with a clear note that each timestamp is the **file time** from the extraction, not the moment the question was asked.
- **Glasses media** — identifies glasses-captured photos/videos two ways: embedded EXIF from `Photos.sqlite` (iOS) and by running **ExifTool** on the files; also catches media in the camera roll (`/DCIM/`, `/Download/Meta AI/`). Detected media is hashed (**MD5 + SHA1**), copied out, thumbnailed in the report, and mapped to **KMZ** for Google Earth.
- **"Examine for yourself" package** — exports the entire Meta AI app-data folder as a hashed ZIP (MD5 + SHA1) so another examiner can open and validate every artifact independently; browse it in-app via the **Examine Yourself** tab.
- **Findings report** — a full HTML report with your case number, examiner, and exhibit number.

## Quick start

### Build the ready-to-run executable (Windows, one time)
1. Double-click **`build_IWMSAN.bat`**
2. It installs the build tools, downloads + bundles **ExifTool**, and produces **`dist\IWMSAN.exe`**
3. Hand out that single `IWMSAN.exe` — GUI, icon, and ExifTool are all built in. No Python needed on machines that run it.

> Prefer not to build? Run **`Run IWMSAN (no build).bat`** (needs Python 3.10+; sets itself up on first run).

### Use it
- **GUI:** launch, enter Case / Examiner / Exhibit, pick the **extraction** and **iOS or Android** workflow + an output folder, click **Analyze**, then **Generate HTML Report**.
- **CLI:**
  ```
  IWMSAN.exe "C:\path\to\extraction" -o "C:\out" --case 2026-001 --examiner "F. Mazzola" --exhibit EX-1
  ```

## Outputs (in your output folder)

| File / folder | Contents |
|---|---|
| `IWMSAN_Report.html` | Full findings report (case header + everything) |
| `IWMSAN_locations.kmz` | Google Earth map; thumbnails are the placemark icons |
| `media_exif.html` / `.csv` | Every image/video with Make, Model, timestamp, GPS |
| `Glasses_Media\` | Copied glasses media + per-file MD5/SHA1 + hash PDF |
| `Examine for yourself\` | Hashed ZIP of the Meta AI app-data folder + `HASHES.txt` |
| `glasses_queries.txt` | Recovered user queries (with the timestamp caveat) |
| `meta_ai_artifacts.json` | Identifiers + all parsed Meta AI tables |

## Supported extractions
- **Full file system** (Graykey, Cellebrite, etc.) — folder or `.zip`/`.tar`.
- **iTunes-style & UFADE backups** — read directly (`Manifest.db` mapped to logical paths). Logical backups exclude `Library/Caches`, so some spoken-prompt logs may be absent there; linked accounts, glasses identifiers, host-phone info, and media with EXIF are typically still recovered.

## Requirements
- **Build the exe:** Windows + Python 3.10+ + internet (the build script handles PyInstaller, Pillow, pillow-heif, and ExifTool automatically).
- **Run the built exe:** nothing — it's self-contained.

## Credits & third-party
- **ExifTool** by Phil Harvey — downloaded and bundled at build time (freely redistributable).
- **Pillow / pillow-heif** for image & HEIC thumbnails.
- Intro animation uses a generic AI-generated clip (no third-party characters).

## License
See [LICENSE](LICENSE).

## Disclaimer
For authorized examinations only. Provided as-is, with no warranty — see [LICENSE](LICENSE).

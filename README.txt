IWMSAN - "I Wear My Sunglasses At Night"
Meta AI / Ray-Ban Meta smart-glasses forensic parser
Created by Frank Mazzola and Katelyn Rogers, with Claude.
=====================================================================

WHAT IT DOES
  Point it at a full file system extraction (a folder, a .zip/.tar FFS, or an
  iTunes-style / UFADE backup) and it will:
   * recover Meta AI app + Ray-Ban Meta glasses artifacts (glasses serial, model,
     firmware, linked accounts, device sync, identifiers);
   * identify the HOST PHONE the app ran on and report "Meta AI app data recovered
     from": Make, Model, Serial number, IMEI, ICCID, IMSI, Android ID, time zone,
     and Account ID (Apple ID/iCloud on iOS, Google/Gmail account on Android);
   * decode Android Binary XML (ABX) settings/shared_prefs - the binary format used
     by modern Android and virtually all Samsung devices - so android_id and app
     identifiers aren't missed on PRFS/FFS Samsung extractions;
   * list the phone's paired Bluetooth devices and CONFIRM the glasses<->phone
     pairing when a paired address matches the glasses' Bluetooth/pairing ID;
   * identify Meta glasses media two ways: (a) by reading embedded EXIF from
     Photos.sqlite (ZASSET/ZCLOUDMASTERMEDIAMETADATA) so glasses photos/videos are
     flagged with Make/Model/timestamp/GPS even when ExifTool is unavailable or the
     image files were not exported, and (b) by running ExifTool against every file;
   * show detected glasses media in the report as THUMBNAILS with a metadata details
     pane (Make, Model, timestamp, GPS, source) beside each one;
   * build a KMZ for Google Earth whose placemark icons are thumbnails of the
     photos/videos - click one to see Make, Model, timestamp and the GPS data;
   * flag the glasses' Wi-Fi access point (e.g. "RB Meta 00NG") in the phone's known
     networks, and parse the Android DEVICE_SYSTEM_INFO artifact;
   * write a text file of the queries/messages the user spoke to the glasses, with
     a clear note that each timestamp is the FILE TIME from the extraction, NOT the
     moment the question was asked;
   * produce a full findings HTML report (Cyclops-themed) with the case number,
     examiner and exhibit number you enter.

=====================================================================
GET THE READY-TO-GO EXECUTABLE  (one-time, on a Windows PC with internet)
  1. Double-click  build_IWMSAN.bat
  2. It installs the build tools, downloads + bundles ExifTool, and produces:
         dist\IWMSAN.exe
  3. Hand out that single IWMSAN.exe - the GUI, the glasses icon and ExifTool are
     all built in. No Python needed on the machines that run it.

  (Prefer not to build? Run "Run IWMSAN (no build).bat" - it needs Python 3.10+ and
   sets itself up on first run. For metadata, put exiftool.exe next to iwmsan.py.)

=====================================================================
USING IWMSAN
  GUI:  launch it, fill in Case number / Examiner / Exhibit, choose the extraction
        and an output folder, click ANALYZE EXTRACTION, then GENERATE HTML REPORT.
  CLI:  IWMSAN.exe "C:\path\to\extraction" -o "C:\out" --case 2026-001 --examiner "F. Mazzola" --exhibit EX-1

OUTPUTS (in your output folder)
  IWMSAN_Report.html     full findings report (case header + everything)
  IWMSAN_locations.kmz   open in Google Earth; thumbnails are the placemark icons
  media_exif.html/.csv   every image/video with Make, Model, timestamp, GPS
  glasses_queries.txt    recovered user queries to the glasses (+ timestamp caveat)
  meta_ai_artifacts.json identifiers + all parsed Meta AI tables
  About IWMSAN.txt       credits

=====================================================================
EXTRACTION TYPES
  * Full file system (Graykey, Cellebrite, etc.) - folder or .zip/.tar.
  * iTunes-style backup and UFADE backups - read directly (Manifest.db is mapped
    to logical paths). Note: logical/backup extractions exclude Library/Caches, so
    some spoken-prompt logs that live in Caches may not be present at that level;
    linked accounts, glasses identifiers, host-phone info (Info.plist) and media
    with EXIF are typically still recovered.

PREREQUISITES
  * To BUILD the exe: Windows + Python 3.10+ + internet (build_IWMSAN.bat handles
    PyInstaller, Pillow, pillow-heif and ExifTool automatically).
  * To RUN the built IWMSAN.exe: nothing - it's self-contained.
  * Optional: a video frame grabber is not bundled; video placemark icons use an
    embedded preview when present, else a glasses icon. Image thumbnails and HEIC
    are handled by the bundled Pillow/pillow-heif.

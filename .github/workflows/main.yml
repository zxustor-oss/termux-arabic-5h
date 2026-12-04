name: Build Termux Arabic

on:
  push:
    branches: [main]
  workflow_dispatch:

jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-java@v5
        with:
          distribution: temurin
          java-version: '17'

      - name: Get Termux source
        run: |
          git init -q .
          git fetch -q --depth 1 https://github.com/termux/termux-app 8629e632fcb95da272221be327db653fb24befe9
          git checkout -q FETCH_HEAD

      - name: Add Arabic support and permissions
        run: |
          python3 - <<'PY'
          def sub(path, old, new):
              with open(path, encoding="utf-8") as f:
                  s = f.read()
              assert s.count(old) == 1, "patch failed: " + old
              with open(path, "w", encoding="utf-8") as f:
                  f.write(s.replace(old, new))

          R = "terminal-view/src/main/java/com/termux/view/TerminalRenderer.java"
          sub(R, "            int currentCharIndex = 0;\n",
                 "            int currentCharIndex = 0;\n            boolean lastRunArabic = false;\n")
          sub(R, "                if (style != lastRunStyle || insideCursor != lastRunInsideCursor || insideSelection != lastRunInsideSelection || fontWidthMismatch || lastRunFontWidthMismatch) {\n",
                 "                boolean arabic = isArabic(codePoint);\n"
                 "                if (codePoint == ' ' && lastRunArabic) {\n"
                 "                    int next = currentCharIndex;\n"
                 "                    while (next < charsUsedInLine && line[next] == ' ') next++;\n"
                 "                    arabic = next < charsUsedInLine && isArabic(line[next]);\n"
                 "                }\n\n"
                 "                if (style != lastRunStyle || insideCursor != lastRunInsideCursor || insideSelection != lastRunInsideSelection\n"
                 "                    || arabic != lastRunArabic || (!arabic && (fontWidthMismatch || lastRunFontWidthMismatch))) {\n")
          sub(R, "                    lastRunFontWidthMismatch = fontWidthMismatch;\n                }\n",
                 "                    lastRunFontWidthMismatch = fontWidthMismatch;\n                    lastRunArabic = arabic;\n                }\n")
          sub(R, "        mes = mes / mFontWidth;\n",
                 "        boolean rtl = false;\n"
                 "        for (int i = startCharIndex; i < startCharIndex + runWidthChars; i++) {\n"
                 "            if (isArabic(text[i])) { rtl = true; break; }\n"
                 "        }\n"
                 "        if (rtl) mes = mTextPaint.measureText(text, startCharIndex, runWidthChars);\n\n"
                 "        mes = mes / mFontWidth;\n")
          sub(R, "left, y - mFontLineSpacingAndAscent, false, mTextPaint);",
                 "left, y - mFontLineSpacingAndAscent, rtl, mTextPaint);")
          sub(R, "    private void drawTextRun(",
                 "    private static boolean isArabic(int c) {\n"
                 "        return (c >= 0x0600 && c <= 0x06FF) || (c >= 0x0750 && c <= 0x077F)\n"
                 "            || (c >= 0x08A0 && c <= 0x08FF) || (c >= 0xFB50 && c <= 0xFDFF)\n"
                 "            || (c >= 0xFE70 && c <= 0xFEFC);\n"
                 "    }\n\n"
                 "    private void drawTextRun(")

          M = "app/src/main/AndroidManifest.xml"
          extra = "".join('<uses-permission android:name="android.permission.%s" />\n    ' % p for p in
              "CAMERA RECORD_AUDIO ACCESS_FINE_LOCATION ACCESS_COARSE_LOCATION READ_CONTACTS BLUETOOTH BLUETOOTH_ADMIN BLUETOOTH_CONNECT BLUETOOTH_SCAN READ_SMS SEND_SMS RECEIVE_SMS READ_CALENDAR WRITE_CALENDAR ACCESS_WIFI_STATE CHANGE_WIFI_STATE READ_PHONE_STATE ACCESS_BACKGROUND_LOCATION CHANGE_NETWORK_STATE CHANGE_WIFI_MULTICAST_STATE NEARBY_WIFI_DEVICES BLUETOOTH_ADVERTISE NFC TRANSMIT_IR WRITE_CONTACTS GET_ACCOUNTS CALL_PHONE READ_CALL_LOG WRITE_CALL_LOG READ_PHONE_NUMBERS ANSWER_PHONE_CALLS RECEIVE_MMS RECEIVE_WAP_PUSH BODY_SENSORS ACTIVITY_RECOGNITION USE_BIOMETRIC USE_FINGERPRINT READ_MEDIA_IMAGES READ_MEDIA_VIDEO READ_MEDIA_AUDIO ACCESS_MEDIA_LOCATION POST_NOTIFICATIONS ACCESS_NOTIFICATION_POLICY WRITE_SETTINGS QUERY_ALL_PACKAGES KILL_BACKGROUND_PROCESSES REQUEST_DELETE_PACKAGES SET_WALLPAPER MODIFY_AUDIO_SETTINGS EXPAND_STATUS_BAR DISABLE_KEYGUARD USE_FULL_SCREEN_INTENT SCHEDULE_EXACT_ALARM".split())
          sub(M, '<uses-permission android:name="android.permission.INTERNET" />',
                 extra + '<uses-permission android:name="android.permission.INTERNET" />')
          print("patch ok")
          PY

      - name: Bundle Engineers Defensive & Intel Toolkit
        run: |
          mkdir -p app/src/main/assets/eng_toolkit
          cat > app/src/main/assets/eng_toolkit/eng_hub.py <<'TOOLKIT_PY'
          #!/usr/bin/env python3
          # -*- coding: utf-8 -*-
          """Engineering Defensive, Forensics, Recon & Intel Correlation Hub for Termux."""
          import argparse
          import difflib
          import hashlib
          import json
          import os
          import re
          import shutil
          import sqlite3
          from datetime import datetime, timezone

          WORKSPACE = os.path.expanduser("~/eng_workspace")
          SUBDIRS = [
              "entities",
              "domains",
              "organizations",
              "infrastructure",
              "evidence",
              "reports",
              "exports",
          ]
          RELIABILITY_LEVELS = (
              "Verified",
              "Corroborated",
              "Unverified",
              "Conflicting",
              "Outdated",
              "Inferred",
          )
          MAGIC_SIGS = [
              (b"%PDF-", "PDF Document"),
              (b"\x89PNG\r\n\x1a\n", "PNG Image"),
              (b"\xff\xd8\xff", "JPEG Image"),
              (b"PK\x03\x04", "ZIP / APK / Office Archive"),
              (b"\x7fELF", "ELF Executable"),
              (b"MZ", "PE / Windows Executable"),
              (b"SQLite format 3\x00", "SQLite 3 Database"),
          ]

          def init_workspace():
              os.makedirs(WORKSPACE, exist_ok=True)
              for d in SUBDIRS:
                  os.makedirs(os.path.join(WORKSPACE, d), exist_ok=True)
              db_path = os.path.join(WORKSPACE, "intel_hub.db")
              conn = sqlite3.connect(db_path)
              conn.executescript("""
                  CREATE TABLE IF NOT EXISTS sources (
                      id INTEGER PRIMARY KEY AUTOINCREMENT,
                      title TEXT NOT NULL,
                      url_or_ref TEXT,
                      collected_at TEXT NOT NULL
                  );
                  CREATE TABLE IF NOT EXISTS entities (
                      id INTEGER PRIMARY KEY AUTOINCREMENT,
                      name TEXT NOT NULL,
                      entity_type TEXT NOT NULL,
                      notes TEXT
                  );
                  CREATE TABLE IF NOT EXISTS relationships (
                      id INTEGER PRIMARY KEY AUTOINCREMENT,
                      source_entity_id INTEGER,
                      target_entity_id INTEGER,
                      relation TEXT NOT NULL
                  );
                  CREATE TABLE IF NOT EXISTS evidence (
                      id INTEGER PRIMARY KEY AUTOINCREMENT,
                      file_path TEXT NOT NULL,
                      file_type TEXT,
                      sha256 TEXT NOT NULL,
                      sha512 TEXT NOT NULL,
                      recorded_at TEXT NOT NULL
                  );
                  CREATE TABLE IF NOT EXISTS timeline_events (
                      id INTEGER PRIMARY KEY AUTOINCREMENT,
                      event_date TEXT NOT NULL,
                      summary TEXT NOT NULL,
                      source_id INTEGER,
                      reliability TEXT NOT NULL
                  );
                  CREATE TABLE IF NOT EXISTS notes (
                      id INTEGER PRIMARY KEY AUTOINCREMENT,
                      topic TEXT NOT NULL,
                      content TEXT NOT NULL,
                      updated_at TEXT NOT NULL
                  );
                  CREATE TABLE IF NOT EXISTS audit_log (
                      id INTEGER PRIMARY KEY AUTOINCREMENT,
                      actor TEXT NOT NULL,
                      action TEXT NOT NULL,
                      ts TEXT NOT NULL
                  );
              """)
              conn.commit()
              conn.close()
              print(f"Workspace initialized at {WORKSPACE}")

          def detect_magic(path):
              with open(path, "rb") as f:
                  head = f.read(32)
              for sig, label in MAGIC_SIGS:
                  if head.startswith(sig):
                      return label
              return "Text or Unknown Binary"

          def inspect_file(path):
              if not os.path.isfile(path):
                  raise FileNotFoundError(f"File not found: {path}")
              h256 = hashlib.sha256()
              h512 = hashlib.sha512()
              with open(path, "rb") as f:
                  for chunk in iter(lambda: f.read(65536), b""):
                      h256.update(chunk)
                      h512.update(chunk)
              st = os.stat(path)
              result = {
                  "file": os.path.basename(path),
                  "size_bytes": st.st_size,
                  "magic_type": detect_magic(path),
                  "sha256": h256.hexdigest(),
                  "sha512": h512.hexdigest(),
                  "mtime_utc": datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat(),
              }
              print(json.dumps(result, ensure_ascii=False, indent=2))

          def diff_files(file_a, file_b):
              with open(file_a, encoding="utf-8", errors="replace") as fa:
                  lines_a = fa.readlines()
              with open(file_b, encoding="utf-8", errors="replace") as fb:
                  lines_b = fb.readlines()
              diff = difflib.unified_diff(lines_a, lines_b, fromfile=file_a, tofile=file_b)
              print("".join(diff) or "No differences found.")

          def defang_ioc(value):
              value = re.sub(r"^https?://", lambda m: m.group(0).replace("http", "hxxp"), value, flags=re.I)
              return value.replace(".", "[.]")

          def analyze_ioc(value):
              kind = "unknown"
              if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", value):
                  kind = "IPv4"
              elif re.fullmatch(r"[A-Fa-f0-9]{64}", value):
                  kind = "SHA-256"
              elif re.fullmatch(r"[A-Fa-f0-9]{32}", value):
                  kind = "MD5"
              elif re.match(r"^CVE-\d{4}-\d{4,}$", value, re.I):
                  kind = "CVE"
              elif value.startswith(("http://", "https://")):
                  kind = "URL"
              elif "." in value:
                  kind = "Domain"
              print(json.dumps({
                  "raw_input": value,
                  "ioc_type": kind,
                  "defanged": defang_ioc(value) if kind in ("IPv4", "URL", "Domain") else value,
                  "mode": "defensive_read_only",
              }, ensure_ascii=False, indent=2))

          def main():
              parser = argparse.ArgumentParser(description="Termux Engineers Defensive & Intel Hub")
              sub = parser.add_subparsers(dest="cmd", required=True)
              sub.add_parser("init", help="Initialize ~/eng_workspace and SQLite DB")
              p_insp = sub.add_parser("inspect", help="Read-only file hash & magic-byte inspection")
              p_insp.add_argument("path")
              p_diff = sub.add_parser("diff", help="Compare two text file versions")
              p_diff.add_argument("file_a")
              p_diff.add_argument("file_b")
              p_ioc = sub.add_parser("ioc", help="Classify and defang an IOC defensively")
              p_ioc.add_argument("value")
              args = parser.parse_args()
              if args.cmd == "init":
                  init_workspace()
              elif args.cmd == "inspect":
                  inspect_file(args.path)
              elif args.cmd == "diff":
                  diff_files(args.file_a, args.file_b)
              elif args.cmd == "ioc":
                  analyze_ioc(args.value)

          if __name__ == "__main__":
              main()
          TOOLKIT_PY

          cat > app/src/main/assets/eng_toolkit/setup_eng_toolkit.sh <<'SETUP_SH'
          #!/data/data/com.termux/files/usr/bin/bash
          set -e
          export PYTHONUTF8=1
          mkdir -p "$HOME/eng_workspace"/{entities,domains,organizations,infrastructure,evidence,reports,exports}
          cp -f "$(dirname "$0")/eng_hub.py" "$HOME/eng_workspace/eng_hub.py"
          chmod +x "$HOME/eng_workspace/eng_hub.py"
          python3 "$HOME/eng_workspace/eng_hub.py" init
          echo "Engineers Toolkit ready in $HOME/eng_workspace"
          SETUP_SH
          chmod +x app/src/main/assets/eng_toolkit/eng_hub.py app/src/main/assets/eng_toolkit/setup_eng_toolkit.sh

      - name: Build
        env:
          TERMUX_PACKAGE_VARIANT: apt-android-7
        run: ./gradlew assembleDebug

      - uses: actions/upload-artifact@v4
        with:
          name: Termux-Arabic-apk
          path: |
            app/build/outputs/apk/debug/*arm64-v8a.apk
            app/src/main/assets/eng_toolkit/*
          if-no-files-found: error

#!/usr/bin/python3
import hashlib
import json
from pathlib import Path

base = Path(__file__).resolve().parent
files = ['bin/link-core', 'ui/app.py', 'ui/storage.py', 'system/link-vpn-helper',
         'system/org.linkvpn.connect.policy', 'LICENSE', 'README.md', 'THIRD_PARTY_NOTICES.md', 'Link VPN.desktop']
manifest = {'application': 'Link VPN', 'version': '0.2.2',
            'files': {name: hashlib.sha256((base / name).read_bytes()).hexdigest() for name in files}}
(base / 'manifest.json').write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + '\n')

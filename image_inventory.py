"""Non-sensitive image inventory for comparison with CI, not an exact-image attestation."""
import hashlib
import importlib.metadata
import json
import pathlib
import platform
import sqlite3
import ssl
import subprocess
import sys

ROOT=pathlib.Path(__file__).resolve().parent

def inventory():
    files=sorted(p for p in ROOT.iterdir() if p.is_file() and p.name in ('requirements.txt','server.py','volume_startup.py','storage_core.py','backup_lifecycle.py','launch_config.py','image_inventory.py','infrastructure.py','privacy.py','account_security.py','account_recovery.py','security_review.py','moderation.py','intelligence.py','site_pages.py','index.html','research.html','admin.html','policies.html','favicon.svg','archive_seed.json','production_snapshot.json'))
    apk=subprocess.run(['apk','info','-v'],check=True,capture_output=True,text=True).stdout.splitlines()
    return {'alpine':pathlib.Path('/etc/alpine-release').read_text().strip(),
            'architecture':platform.machine(),'python':platform.python_version(),
            'sqlite':sqlite3.sqlite_version,'openssl':ssl.OPENSSL_VERSION,
            'os_packages':sorted(apk),
            'python_packages':sorted(f'{d.metadata["Name"]}=={d.version}' for d in importlib.metadata.distributions()),
            'application_sha256':{p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in files}}

if __name__=='__main__': print(json.dumps(inventory(),indent=2,sort_keys=True))

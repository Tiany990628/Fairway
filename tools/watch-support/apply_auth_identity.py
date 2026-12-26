"""Name the app in GrandSlam sign-in requests (error -20970 fix).

Since 2026-12-25 Apple answers a GrandSlam `init` that doesn't say which
app it comes from with -20970 ("Your account information was entered
incorrectly") before checking the password. SideInstaller v2.7.1 fixed
this by sending X-Apple-I-Client-Bundle-Id and X-Apple-Client-App-Name
headers on the password exchange (init/complete); any name works.

SideSign's sendAuthenticationRequest builds those requests without the
headers, so add them there. This covers init, complete and apptokens.
"""
from pathlib import Path
import sys


def replace(root, path, before, after):
    target = root / path
    text = target.read_text(encoding='utf-8')
    assert text.count(before) == 1, f'Unexpected upstream source: {path}: {before[:60]}'
    target.write_text(text.replace(before, after), encoding='utf-8', newline='\n')


def apply(sign):
    path = 'Sources/DeveloperPortal/Authentication.swift'
    replace(sign, path,
            '            "User-Agent": h.grandSlam.userAgent,\n'
            '            "Connection": "close"',
            '            "User-Agent": h.grandSlam.userAgent,\n'
            '            // Since 2026-12-25 GrandSlam answers an init that names no app\n'
            '            // with -20970 before checking the password; name the app.\n'
            '            "X-Apple-I-Client-Bundle-Id": "com.SideStore.SideStore",\n'
            '            "X-Apple-Client-App-Name": "SideStore",\n'
            '            "Connection": "close"')


if __name__ == '__main__':
    apply(Path(sys.argv[1]).resolve())

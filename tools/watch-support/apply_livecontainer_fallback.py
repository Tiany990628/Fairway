"""Fall back to a private sandbox container when the App Group is inaccessible.

Running inside LiveContainer as a guest app, the shared App Group container
is not granted, so `altstoreSharedDirectory` is nil and SideStore refuses to
start ("App Group Container Inaccessible ... Refusing to create or use a
private sandbox fallback database"). That blocks the recovery path where a
fixed SideStore runs in LiveContainer to reinstall the home-screen copy.

When the App Group container is missing or unwritable, use a private
Application Support directory instead. On a normal home-screen install the
App Group is accessible and writable, so behavior there is unchanged.
Database, backups and anisette state all derive from this directory;
pairing files already live in Documents. Widget data will not be shared
in fallback mode, which is acceptable degradation for a guest install.
"""
from pathlib import Path
import sys


def replace(root, path, before, after):
    target = root / path
    text = target.read_text(encoding='utf-8')
    assert text.count(before) == 1, f'Unexpected upstream source: {path}: {before[:60]}'
    target.write_text(text.replace(before, after), encoding='utf-8', newline='\n')


def apply(root):
    path = 'Shared/Extensions/FileManager+SharedDirectories.swift'
    replace(root, path,
            '        guard let appGroup = Bundle.main.altstoreAppGroup else {\n'
            '            return nil\n'
            '        }\n'
            '        \n'
            '        let sharedDirectoryURL = self.containerURL(forSecurityApplicationGroupIdentifier: appGroup)\n'
            '        return sharedDirectoryURL\n',
            '        if let appGroup = Bundle.main.altstoreAppGroup,\n'
            '           let sharedDirectoryURL = self.containerURL(forSecurityApplicationGroupIdentifier: appGroup),\n'
            '           self.isWritableFile(atPath: sharedDirectoryURL.path) {\n'
            '            return sharedDirectoryURL\n'
            '        }\n'
            '\n'
            '        // App Group container inaccessible (e.g. running as a\n'
            '        // LiveContainer guest): fall back to a private sandbox\n'
            '        // container instead of refusing to start.\n'
            '        guard let applicationSupportURL = self.urls(for: .applicationSupportDirectory, in: .userDomainMask).first else {\n'
            '            return nil\n'
            '        }\n'
            '        let fallbackDirectoryURL = applicationSupportURL.appendingPathComponent("SideStoreSharedFallback", isDirectory: true)\n'
            '        try? self.createDirectory(at: fallbackDirectoryURL, withIntermediateDirectories: true, attributes: nil)\n'
            '        return fallbackDirectoryURL\n')


if __name__ == '__main__':
    apply(Path(sys.argv[1]).resolve())

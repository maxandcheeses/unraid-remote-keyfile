#### Remote Keyfile

Unlocks an encrypted array at boot with its passphrase from a Remote Keyfile key server, so the array starts without typing it. Boot never waits: the request runs in the background over mutual TLS, only while the array is locked. The passphrase is stored on the key server encrypted to this server's own certificate, is checked against an encrypted disk before use, and is deleted the moment the array has started. Set it up under Settings → User Utilities → Remote Keyfile with a pairing code or a pasted client bundle.

**Maintainer:** Maxwell Luong

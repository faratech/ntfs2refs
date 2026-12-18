# Security

ntfs2refs runs as an administrator and writes to disks, so a flaw in it can
matter beyond the volume it converts.

## Reporting a vulnerability

Report it privately: on this repository's **Security** tab, choose
[**Report a vulnerability**](https://github.com/faratech/ntfs2refs/security/advisories/new).
Do not open a public issue for it.

Include the version (`ntfs2refs --version`), the release tag or source
commit if known, the Windows build and the steps that led to the problem.
Identify the route, such as a WinRE restart, offline conversion, standalone
VHDX job, recovery or update. Remove credentials, private paths and file
contents from any example. Keep disk images and recovery records private.

What counts:

- the converter can be made to write outside the volume it was told to
  convert and its working directory;
- a standalone VHDX job can be made to overwrite its read-only input,
  an unrelated file or an existing destination;
- it can be made to run something it was not told to run, or to give a user
  rights they did not have;
- a release's executables are not the signed ones its release notes name;
- `ntfs2refs update` installs anything that is not a release's executable,
  signed by Fara Technologies LLC through Microsoft Trusted Signing, at
  exactly the version it names, newer than the one running (the guide's
  "Update" lists what it checks).

## What is not a vulnerability

A conversion that fails, refuses a volume or loses data is a fault, and a
serious one, but not a security report:
[report it as a result](https://github.com/faratech/ntfs2refs/issues/new?template=report.yml).

## Versions

Only the latest release is looked at. When a development build and a
published archive report the same version, specify which one you used.
The software is experimental and comes
with no warranty: see [DISCLAIMER.md](DISCLAIMER.md).

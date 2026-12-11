# Report a Windows PC to duckCVE

`duckcve-report.ps1` reads the Windows build and the versions of the apps in a list, and keeps one
installation per app in duckCVE up to date. It only reads from the PC and never installs anything.
It needs Windows 10 or 11 and the built-in Windows PowerShell 5.1; no administrator rights.

## Set up a PC

1. Create a folder such as `%USERPROFILE%\.duckcve` and copy `duckcve-report.ps1` into it.
2. Copy `config.example.json` to `config.json` there and set your `url`.
3. Copy `apps.example.json` to `apps.json` and edit it (see below). Apps that a PC doesn't have are
   skipped, so every PC can use the same list.
4. Create an API token for this PC in duckCVE and save it as `token` in the folder. A token has full
   access to the API: use one per PC, so you can revoke it alone.
5. Try it, then register the daily task:

```powershell
powershell -ExecutionPolicy RemoteSigned -File .\duckcve-report.ps1 -DryRun
powershell -ExecutionPolicy RemoteSigned -File .\duckcve-report.ps1
powershell -ExecutionPolicy RemoteSigned -File .\duckcve-report.ps1 -Install
```

If Windows refuses to run a downloaded script, run `Unblock-File .\duckcve-report.ps1` once.
`-Install -At 18:30` sets another time, `-Uninstall` removes the task. Results go to `report.log`.

## What it does in duckCVE

- Entries are called `<app> @ <pc name>` and tagged `host:<pc name>`. The script never touches
  entries that don't end in this PC's name. Don't change that ending, or it creates a new entry.
- A missing product is created from the list, and its advisories are fetched. Existing products are
  used as they are (matched by name).
- An app that is gone is disabled, not deleted. An entry you disabled yourself stays disabled.
- The notes of the `windows` entry show when the PC last reported. An old date means its versions
  may be out of date.

## The app list

Each app has a `key` (for the label), a `product` (sent to duckCVE when it doesn't exist yet) and one
way to find it:

| Field | Finds |
|---|---|
| `"windows": true` | the Windows build; the product follows the release (`Windows 11 25H2`) |
| `registry` | a regular expression for the name under "Installed apps". A group `(?<version>...)` takes the version from the name |
| `folders` | folders whose subfolders are versions, such as the .NET runtimes |
| `appx` | a Store package name |

If several versions are installed, the oldest is reported. `"lines": 2` makes one entry per
`major.minor` instead (Python 3.10 and 3.14), `"lines": 1` one per major version.

Check that an app has CVE data before you rely on it: "no findings" for an app that NVD doesn't cover
means nothing.

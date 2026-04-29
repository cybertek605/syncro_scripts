# LOLRMM Syncro Detector

A lightweight PowerShell detector for unauthorized Living-off-the-Land RMM (LOLRMM) tools, designed for use with SyncroMSP.

## Overview

This script pulls the [LOLRMM catalog](https://lolrmm.io/), inspects the endpoint for unauthorized RMM artifacts, and raises a Syncro alert on findings. It is designed to be run as a SYSTEM scheduled task via Syncro RMM.

### Key Features

- **Multi-layered Detection**:
  - Running processes (including PE metadata inspection)
  - Installed services
  - Live network sockets (Established connections)
  - Scheduled tasks
  - Registry artifacts
- **Conservative Matching**: Designed to reduce false positives by tying output to explicit LOLRMM tool matches.
- **Syncro Integration**: Automatically creates `Rmm-Alert` and updates asset fields if the Syncro module is present.
- **Integrity Checks**: Caches the LOLRMM feed locally with SHA-256 hash verification to prevent tampering.
- **Allowlist Support**: Fully configurable via Syncro Script Variables to allow approved RMM tools (e.g., Splashtop, Syncro).

## Deployment

### Prerequisites

- PowerShell 5.1+
- Syncro RMM Agent (recommended for full functionality)

### Setup in Syncro

1. Create a new script in your Syncro Script Library.
2. Paste the contents of `lolrmm_syncro_detector.ps1`.
3. (Optional) Define the following Script Variables in Syncro to customize the allowlist:
   - `approved_domains`: Comma-separated list (e.g., `splashtop.com,syncromsp.com`)
   - `approved_process_names`: Comma-separated list (e.g., `splashtopremote,splashtopservice`)
   - `approved_path_patterns`: Comma-separated list (e.g., `*\Splashtop*,*\Syncro*`)
   - `approved_publishers`: Comma-separated list (e.g., `Splashtop Inc.,Servably, Inc.`)

## How it Works

The detector performs the following steps:
1. **Feed Acquisition**: Downloads the latest `rmm_tools.json` from `lolrmm.io`. If the download fails, it falls back to a verified local cache.
2. **Indicator Mapping**: Parses the catalog into searchable indicators (filenames, product names, domains, registry keys).
3. **Scanning**: Iterates through the detection layers to find matches.
4. **Filtering**: Removes any matches that are part of the allowlist or the built-in exclusion list (e.g., browsers, system processes).
5. **Alerting**: If unauthorized tools are found, it generates a detailed report and triggers a Syncro `Rmm-Alert`.

## Security Considerations

- **ReadOnly**: This script is a detector only; it does not perform remediation (removal) of discovered tools.
- **Point-in-Time**: Network detection is point-in-time and does not provide historical flow logging.
- **SYSTEM Context**: Designed to run as SYSTEM to ensure access to all processes and protected registry hives.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Credits

- Maintained by [Cybertek Systems](https://cybertek.systems)
- Catalog data provided by [lolrmm.io](https://lolrmm.io)

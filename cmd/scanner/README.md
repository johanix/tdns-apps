# **tdns-scanner**

## Description

**tdns-scanner** is a service that runs the tdns scanner on its own. Scan
requests list one or more zones and one or more things to look up and compare
to possible existing data. Typical data to look up include child CDS and CSYNC
records (CDS, CSYNC) and DNSKEY records. It analyzes CSYNC records according to
RFC 7477 to detect and process delegation changes in child zones.

The scanner takes scan requests from an internal queue, processes them, and
can send RFC 9567 error reports when certain conditions are met. In tdns, the
`/scanner` API endpoint and CDS, CSYNC and DNSKEY NOTIFYs feed that queue.
tdns-scanner has neither today; see [API](#api) below.

## Functionality

The scanner performs the following operations:

1. **CSYNC Analysis**: When scanning a zone for CSYNC records, it:
   - Queries the child zone's CSYNC record over TCP
   - Analyzes the CSYNC flags (immediate, UseMinSOA)
   - Checks if the CSYNC has already been processed (by comparing MinSOA)
   - Queries the child zone's SOA record to ensure stability during analysis
   - Analyzes changes in NS records, A glue records, and AAAA glue records
   - Compares current delegation data with new data from the child zone
   - Updates delegation information when changes are detected

2. **CDS Scanning**: Scans zones for CDS (Child DS) records and can send
   RFC 9567 error reports.

3. **DNSKEY Scanning**: Scans zones for DNSKEY records.

4. **Periodic Operation**: Runs on a configurable interval (default: 10 seconds)
   to process scan requests.

## Design Constraints

1. The scanner operates as a background service that processes scan requests
   asynchronously.

2. CSYNC analysis follows RFC 7477 semantics:
   - Queries are performed over TCP for reliability
   - SOA stability is verified before and after analysis
   - Only in-bailiwick nameservers are analyzed for glue records
   - Changes are detected by comparing current delegation data with new data

3. The scanner maintains state about processed CSYNC records (MinSOA values)
   to avoid reprocessing the same CSYNC records.

4. Error reporting: The scanner can send RFC 9567 error reports when certain
   operations are not yet implemented (e.g., CDS scanning).

## Configuration

The scanner is configured via a YAML configuration file (default:
`tdns-scanner.yaml`). Key configuration sections include:

- `scanner.interval`: Interval in seconds between scan cycles (minimum 10 seconds)
- `apiserver`: the management API: TLS 1.3 on `addresses`, clients by
  certificate pin in the access file, and the local admin socket
- `listeners`: required by tdns v2, although the scanner serves no DNS
- `imrengine`: Internal resolver (IMR) configuration for DNS queries
- `log.file`: Log file path
- `db.file`: Database file path for storing scanner state

## API

tdns-scanner serves the common management endpoints (`/ping`, `/command`,
`/config`, `/access`, `/debug`). It does not serve the `/scanner` endpoints
(scan, status, delete) that the CLI's `scanner` commands call: tdns
registers those only in its full API router, and tdns-scanner uses the
simple one. It runs no DNS listener either, so no NOTIFY reaches it. The
scanner built on the v1 library had neither.

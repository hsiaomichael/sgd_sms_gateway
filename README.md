# SGd SMS Gateway / Simulator

A Python-based **Diameter SGd simulator / interoperability helper** for exercising **MME ↔ SGd / SMS-over-SGd** message flows in lab and integration environments.

This project provides a lightweight TCP Diameter endpoint that can:

- Accept **CER** and return **CEA**
- Accept **DWR** and return **DWA**
- Accept **OFR** and return **OFA**
- Accept **TFR** and return **TFA**
- Originate **MO SMS over SGd using OFR** from the built-in CLI
- Build SMS TPDUs using **GSM 7-bit** or **UCS2**
- Support **multipart SMS** with standard concatenation UDH
- Support **TON.NPI.MSISDN** input format for A-Party, B-Party, and SC Address

> **Important**
>
> This is a **simulator / interoperability tool**, not a production SMSC.

---

## Features

### Diameter / SGd features

- Diameter TCP listener on configurable host/port
- Handles the following Diameter commands:
  - `CER / CEA`
  - `DWR / DWA`
  - `OFR / OFA`
  - `TFR / TFA`
- Uses **3GPP SGd Application-Id = 16777313**
- Includes **3GPP vendor-specific AVPs** where needed
- Preserves **Vendor-Specific AVP flags** correctly
- Includes `Session-Id` in OFA/TFA answers when present
- Uses a stable `Origin-State-Id` for the process lifetime

### SMS features

- **AUTO** encoding detection:
  - GSM7 if all characters are representable
  - UCS2 otherwise
- **GSM 7-bit** packing
- **UCS2** encoding
- **Multipart SMS** support with **8-bit concatenation UDH**
- Per-segment TPDU generation and per-segment `Session-Id`
- Relative validity period support
- Optional strict UCS2 behavior for non-BMP characters

### Addressing features

The script supports both:

1. **Explicit TON/NPI input**
2. **Legacy raw MSISDN input**

Supported explicit format:

```text
TON.NPI.MSISDN
```

Examples:

```text
1.1.817085070001   # TON=1, NPI=1, International-style
0.1.07083000002    # TON=0, NPI=1, National/local-style
```

This format is accepted for:

- `DEFAULT_A_PARTY`
- `DEFAULT_B_PARTY`
- `SC_ADDRESS`
- CLI runtime input for A-Party / B-Party

Legacy input such as `+817085074239` or `07083029251` is still accepted.

---

## Files

### 1) Python script

Recommended current script file:

```text
SgdSmsGateway.py
```

This version:

- supports `TON.NPI.MSISDN`
- removes hardcoded runtime configuration defaults from `AppConfig`
- requires configuration values to be provided through the INI file

### 2) Configuration file

Recommended current configuration file:


```text
SgdSmsGateway.py
SgdSmsGateway.ini
```

because the script loads:

```python
CONFIG_PATH = 'SgdSmsGateway.ini'
```

---

## Requirements

- Python **3.6+**
- No third-party dependencies required

Uses only Python standard library modules such as:

- `socket`
- `struct`
- `threading`
- `configparser`
- `itertools`
- `re`
- `time`

---

## Configuration

The script reads all runtime configuration from the INI file.

### Required sections

The following sections are required:

- `[identity]`
- `[network]`
- `[cli]`
- `[sgd]`
- `[sms]`

If any required section or key is missing, the script exits with a **fatal configuration error**.



---

## Key configuration fields

### `[identity]`

- `SERVER_ORIGIN_HOST` - Diameter Origin-Host advertised by the simulator
- `SERVER_ORIGIN_REALM` - Diameter Origin-Realm advertised by the simulator
- `SERVER_PRODUCT_NAME` - Product-Name AVP
- `SERVER_VENDOR_ID` - Vendor-Id AVP
- `FIRMWARE_REVISION` - Firmware-Revision AVP
- `SUPPORTED_VENDOR_IDS` - Comma-separated vendor IDs advertised in CEA

### `[network]`

- `BIND_HOST` - Local bind address
- `DIAMETER_PORT` - TCP listen port
- `LISTEN_BACKLOG` - Socket listen backlog
- `SOCKET_TIMEOUT` - Per-connection inactivity timeout (seconds)
- `MAX_MSG_LEN` - Maximum accepted Diameter message length

### `[cli]`

- `DEFAULT_A_PARTY` - Default source address in `TON.NPI.MSISDN` or raw MSISDN form
- `DEFAULT_B_PARTY` - Default destination address in `TON.NPI.MSISDN` or raw MSISDN form
- `DEFAULT_TEXT` - Default SMS text for CLI-originated OFR
- `DEFAULT_ENCODING` - `AUTO`, `GSM7`, or `UCS2`
- `DEFAULT_VP_REL_MINUTES` - Relative validity period in minutes

### `[sgd]`

- `DESTINATION_REALM` - Destination-Realm AVP for originated OFR
- `SC_ADDRESS` - SMSC address in `TON.NPI.MSISDN` or raw MSISDN form
- `USER_NAME` - User-Name AVP included in SGd originated messages
- `AUTH_SESSION_STATE` - Auth-Session-State AVP
- `SESSION_ID_PREFIX` - Prefix used when generating Session-Id values

### `[sms]`

- `ENABLE_MULTIPART` - Enables multipart SMS segmentation
- `TRUNCATE_IF_MULTIPART_DISABLED` - If `true`, oversize messages are truncated when multipart is disabled
- `CONCAT_REF_START` - Starting reference number for concatenation UDH
- `SINGLE_SMS_GSM7_SEPTETS` - Single-part GSM7 limit
- `CONCAT_SMS_GSM7_SEPTETS` - Multipart GSM7 per-part limit
- `SINGLE_SMS_UCS2_CHARS` - Single-part UCS2 limit
- `CONCAT_SMS_UCS2_CHARS` - Multipart UCS2 per-part limit
- `REPLACE_UNENCODABLE_GSM7` - Replace unsupported GSM7 characters with `?`
- `ALLOW_NON_BMP_UCS2` - If `false`, reject non-BMP UCS2 characters

---

python3 SgdSmsGateway.py

---

## CLI menu

When started, the script launches the Diameter server in a background thread and then presents an interactive CLI.

Main menu:

```text
[CLI] Select option:
 1) Send OFR (A-Party, B-Party, SMS text)
 2) Show counters
 3) Reset counters
 4) List connections
 5) Show Result-Code reference
 6) Show SMS encoding / multipart info
 7) Quit
```

### OFR send flow

When selecting option `1`, the script prompts for:

```text
A-Party (TON.NPI.MSISDN, default 1.1.817085074239):
B-Party (Destination TON.NPI.MSISDN, default 0.1.07083029251):
SMS text (default 'sgd interface test'):
Encoding [AUTO/GSM7/UCS2] (default AUTO):
Validity period minutes (default 15):
```

The script then:

1. Computes SMS length / multipart summary
2. Builds one or more TPDUs
3. Encodes the address fields with TON/NPI-aware TOA
4. Sends SGd OFR(s) over the selected active Diameter connection

---

## Logging behavior

The script logs:

- received Diameter messages (`R<<`)
- transmitted answers / requests (`S>>`)
- OFR transmission details including TPDU summary
- counters and connection information through the CLI

Normal DWR/DWA traffic is intentionally quiet except for error conditions.

---

## Interoperability notes

This version includes several protocol fixes compared with a basic SGd simulator implementation:

- Vendor-specific AVP flags are preserved correctly
- `Session-Id` is echoed in OFA/TFA when present
- `Origin-State-Id` is stable during process lifetime
- CEA advertises SGd support explicitly
- TON/NPI-aware TOA encoding is supported for A-party, B-party, and SC address
- CLI-configurable values are sourced from the INI file rather than hidden code defaults

---

## Notes on TON / NPI

This implementation uses the TON and NPI values **exactly as provided** in `TON.NPI.MSISDN` input.

Examples:

- `1.1.817085074239` → TON=1, NPI=1
- `0.1.07083029251` → TON=0, NPI=1

That means if you provide `0.1.xxxxx`, the script will encode **TON=0** exactly; it will not automatically remap that to TON=2.

---

## Troubleshooting

### Script exits with configuration error

Check that:

- all required sections are present
- all required keys are present
- `DEFAULT_ENCODING` is one of `AUTO`, `GSM7`, `UCS2`
- TON/NPI input values are valid
- `SC_ADDRESS` is configured

### No OFR can be sent

You must have at least one active Diameter TCP connection before selecting **Send OFR**.

### SMS text rejected in UCS2 mode

If the message contains non-BMP characters and `ALLOW_NON_BMP_UCS2 = false`, the script rejects it.

### Multipart not working as expected

Check:

- `ENABLE_MULTIPART`
- `TRUNCATE_IF_MULTIPART_DISABLED`
- GSM7 / UCS2 size thresholds in `[sms]`

---

## Recommended usage

Use this tool when you need to:

- test SGd connectivity with SGd peer
- simulate MO SMS submission over Diameter SGd
- validate TON/NPI behavior in TPDU and SGd AVPs
- verify SMS segmentation and encoding behavior
- observe Diameter request/answer counters and peer connections

---

## Disclaimer

This script is intended for **lab**, **development**, and **interoperability** use.
It is **not** a complete SMSC implementation and does **not** replace production-grade telecom network functions.


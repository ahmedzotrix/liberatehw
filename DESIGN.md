# DESIGN.md — LiberateHW Precision Lab Bench System

## Visual Direction
Daylight **Precision Hardware Bench / Logic Analyzer** (inspired by Braun / Tektronix instrumentation). Clean warm alabaster canvas, machined stone navigation rail, hairline 1px structural borders, restrained signal-copper accent, semantic pastel-tinted byte cells with AAA ink contrast, and strict tabular monospace for binary/hex/code data.

## Color Tokens (WCAG 2.2 AA/AAA Verified)
- Canvas: `#F6F5F1`
- Panel / Rail: `#ECEAE3`
- Elevated Data Surface: `#FFFFFF`
- Border Hairline: `#D8D4C9`
- Primary Ink: `#171614` (> 13:1 on canvas)
- Secondary Ink: `#545047` (> 7:1 on canvas)
- Signal Copper Accent: `#B84A14` (hover `#993B0E`, text `#FFFFFF`, contrast 5.3:1)
- Semantic Byte Roles:
  - Constant: `#EFECE6` / ink `#3E3A32`
  - Variable: `#FEF2E8` / ink `#8C3409`
  - Sequence Counter: `#EBF3FA` / ink `#174B7A`
  - Checksum / Verified: `#E8F5EE` / ink `#155736`
  - Trailer: `#F3EEF8` / ink `#4E2A78`
  - Alert / Encryption: `#FDF0EE` / ink `#962319`

## Typography & Bidi Rules
- UI Sans: `'IBM Plex Sans Arabic', 'IBM Plex Sans', 'Segoe UI', system-ui, sans-serif`
- Data Mono: `'IBM Plex Mono', 'Cascadia Code', Consolas, monospace` with `font-variant-numeric: tabular-nums`
- Every hex frame, protocol identifier (`CRC-16/MODBUS`, `USB HID`, `BLE GATT`), socket address, and numeric+unit string is wrapped in `<bdi dir="ltr">` (`unicode-bidi: isolate`) so Arabic RTL never flips tokens.
- Zero eyebrows/kickers, zero nested rounded cards, zero side-accent bars, zero emoji icons (consistent 1.5px stroke SVG icon set).

#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.10"
# dependencies = ["bleak"]
# ///
"""
wahoo-ble-devmode.py — wirelessly read/write Wahoo ELEMNT device config over BLE.


MECHANISM (reverse-engineered from com.wahoofitness.boltcompanion v1.77.5.2):
    Wahoo ELEMNT head units (BOLT2, ROAM2, ACE) expose a BLE GATT config characteristic
        UUID  A026E019-0A7D-4AB3-97FA-F1500F9FEB8B   (0xE019, "BoltCfg")
    that accepts write packets for device configuration. This is the same "BoltCfg"
    protocol the phone app uses to push settings; there is ZERO application-layer auth —
    no HMAC, nonce, or challenge/response — security relies ENTIRELY on BLE bonding.
    (elemntAppToken is only checked at the app service layer, not by this characteristic.)

    "BoltCfg" set packet (from packets/bolt/cfg/a.java :: b1()):
        byte 0 : 0x01                (BoltCfg SET packet type)
        byte 1 : cfg key code        (d.f.<KEY>.f() — see BOLTCFG table below)
        byte 2+: value, encoded by the key's type:
            bool        -> 1 byte (0/1)
            uint8       -> 1 byte
            uint16      -> 2 bytes little-endian
            uint32      -> 4 bytes little-endian
            time_u32    -> 4 bytes little-endian (seconds)
            float       -> 4 bytes little-endian IEEE-754
            string      -> 1-byte length + UTF-8 (max 255)
            bytes       -> raw bytes (hex on the CLI)
            uint16_list -> uint16 count LE + each item uint16 LE
    A 2-byte packet [0x01, key] with NO value is a QUERY (app: obj==null path).

    Setting APP_PROFILE (0x42) to DEV(3)/FACTORY(4) unlocks the hidden developer features
    (config viewers, GPS/BLE/sensor debug, verbose logging, ADB access, web server :8080).
    But ANY of the 105 config keys can be written — this tool exposes all of them.

    Notification subscribe on the characteristic is required before writes are accepted.

RELATED RESEARCH:
    Noah Clements, "Wahoo Bolt Hidden Debug Mode"
    https://noahclements.com/Wahoo-Bolt-Hidden-Debug-Mode/


"""

import argparse
import asyncio
import struct
import sys

try:
    from bleak import BleakClient, BleakScanner
    from bleak.exc import BleakError
except ImportError:
    print("ERROR: bleak is required. Install with: pip install bleak", file=sys.stderr)
    sys.exit(1)


WAHOO_UUID_BASE = "A026{:04X}-0A7D-4AB3-97FA-F1500F9FEB8B"
CHAR_BOLT_CFG = WAHOO_UUID_BASE.format(0xE019)      # config read/write (57369)
CHAR_BOLT_WCCP = WAHOO_UUID_BASE.format(0xE009)     # WCCP control channel (57353)

ELEMNT_NAME_PREFIXES = ("ELEMNT", "WAHOO ELEMNT", "BOLT", "ROAM", "ACE")

PKT_TYPE_BOLTCFG = 0x01

# WCCP (Wahoo ... Control Protocol) opcodes on CHAR_BOLT_WCCP (packets/wccp/h.a).
WCCP_OP_CONNECTION_INIT = 0x01    # device -> app (notify), carries a connectionId
WCCP_OP_CONNECTION_CONFIRM = 0x06 # app -> device: [0x06, connId]
WCCP_OP_SHUTDOWN = 0x07           # app -> device: [0x07]  (power off)
WCCP_OP_PING = 0x09

# A026 characteristic code -> Wahoo name (from C2301h.g()). Used to label discovery output.
CHAR_NAMES = {
    0xE002: "FW_CP", 0xE009: "WAHOO_CONN_CP (shutdown)", 0xE018: "BWIFI",
    0xE019: "BCFG (config)", 0xE01A: "BSHARE", 0xE01C: "BWORKOUT",
    0xE022: "BNOTIF", 0xE023: "BSENSOR", 0xE036: "BFILE",
    0xE02F: "WAHOO_DFU_PACKET", 0xE030: "WAHOO_DFU_CP",
}


def _wahoo_name(uuid: str) -> str:
    """Map an A026E0xx characteristic UUID to its Wahoo name, if known."""
    u = uuid.lower()
    if u.startswith("a026") and len(u) >= 8:
        try:
            return CHAR_NAMES.get(int(u[4:8], 16), "")
        except ValueError:
            return ""
    return ""


def _char_code(uuid: str):
    u = uuid.lower()
    if u.startswith("a026") and len(u) >= 8:
        try:
            return int(u[4:8], 16)
        except ValueError:
            return None
    return None


# A026 char code -> (name, capability description, tool commands it enables)
CHAR_CAPS = {
    0xE019: ("BCFG", "device config read/write — dev mode + 105 settings", "enable disable set query keys"),
    0xE009: ("WAHOO_CONN_CP", "WCCP control incl. remote power-off", "shutdown"),
    0xE002: ("FW_CP", "firmware control point (DFU / reboot)", ""),
    0xE018: ("BWIFI", "Wi-Fi provisioning (scan / join network)", ""),
    0xE01A: ("BSHARE", "share / file transfer", ""),
    0xE01C: ("BWORKOUT", "workout control (start / stop / page)", ""),
    0xE022: ("BNOTIF", "phone-notification forwarding", ""),
    0xE023: ("BSENSOR", "sensor pairing / data", ""),
    0xE036: ("BFILE", "file transfer (routes / plans / FIT)", ""),
}

# --- Full BoltCfg key registry: NAME -> (code, value_type) ---------------------
# Auto-derived from d.f enum (name->code = f()) + packets/bolt/cfg/a.java b1()
# encoder switch (ordinal->type). 105 keys.
BOLTCFG = {
    'BACKLIGHT'                               : (0x00, 'uint8'),
    'AUTO_UPLOAD_ENABLED'                     : (0x01, 'bool'),
    'BOLT_BATTERY'                            : (0x02, 'uint8'),
    'LED_MODE'                                : (0x04, 'uint8'),
    'TOP_LED_WORKOUT'                         : (0x05, 'bool'),
    'TOP_LED_NOTIF'                           : (0x06, 'bool'),
    'TOP_LED_NAV'                             : (0x07, 'bool'),
    'BUZZ_WORKOUT'                            : (0x08, 'bool'),
    'BUZZ_NOTIF'                              : (0x09, 'bool'),
    'BUZZ_NAV'                                : (0x0a, 'bool'),
    'BUZZ_MARIO'                              : (0x0b, 'bool'),
    'AUTO_PAUSE_SPEED'                        : (0x0c, 'float'),
    'ALERT_PHONE'                             : (0x0d, 'bool'),
    'ALERT_MSG'                               : (0x0e, 'bool'),
    'ALERT_EMAIL'                             : (0x0f, 'bool'),
    'AUTO_SHUTDOWN_DURATION'                  : (0x11, 'uint8'),
    'MUTE'                                    : (0x12, 'bool'),
    'KICKR_MODE_OVERRIDE_ALLOWED'             : (0x14, 'bool'),
    'LED_MODE_OVERRIDE'                       : (0x15, 'uint8'),
    'ZOOM_MIN_LEVEL'                          : (0x16, 'uint8'),
    'FIRST_RUN_STATE'                         : (0x17, 'uint8'),
    'AUTO_LAP_MODE'                           : (0x18, 'uint8'),
    'AUTO_LAP_DIST'                           : (0x19, 'uint16'),
    'AUTO_LAP_TIME'                           : (0x1a, 'uint16'),
    'BACKLIGHT_DURATION_SEC'                  : (0x1b, 'uint8'),
    'UPGRADE_STATE'                           : (0x1c, 'uint8'),
    'UPGRADE_DOWNLOAD_PERCENT'                : (0x1d, 'uint8'),
    'DND_END_TIME'                            : (0x1e, 'time_u32'),
    'DND_INTERVAL'                            : (0x1f, 'time_u32'),
    'FOLLOW_WITH_HEADING'                     : (0x20, 'bool'),
    'SEGMENTS_ENABLED'                        : (0x21, 'bool'),
    'SEGMENTS_AUTO_PAGE_CHANGE'               : (0x22, 'bool'),
    'SEGMENTS_NOTIF_ON_OTHER_PAGES'           : (0x23, 'bool'),
    'SEGMENTS_LEDS'                           : (0x24, 'bool'),
    'SEGMENTS_MUTED'                          : (0x25, 'bool'),
    'WORKOUT_TYPE'                            : (0x26, 'uint16'),
    'USER_OUTDOOR_MODE'                       : (0x27, 'uint8'),
    'PAGE_DEFN'                               : (0x29, 'bytes'),
    'WIFI_NW_COUNT'                           : (0x2a, 'uint8'),
    'INCLUDE_ZERO_IN_AVG_CADENCE'             : (0x2b, 'bool'),
    'PLANS_NOTIF_ON_OTHER_PAGES'              : (0x2c, 'bool'),
    'PLANS_BUZZER'                            : (0x2d, 'bool'),
    'PLANS_LEDS'                              : (0x2e, 'bool'),
    'SEGMENTS_DURING_PLAN'                    : (0x2f, 'bool'),
    'PLAN_AUTO_LAP_ON_INTERVAL'               : (0x30, 'bool'),
    'INCLUDE_ZERO_IN_AVG_POWER'               : (0x31, 'bool'),
    'PROFILE_IDS'                             : (0x32, 'uint16_list'),
    'PROFILE_ID'                              : (0x33, 'uint16'),
    'PROFILE_NAME'                            : (0x34, 'string'),
    'DISPLAY_CFG'                             : (0x35, 'bytes'),
    'AUTO_UPDATE'                             : (0x38, 'bool'),
    'WATCHFACE_CFG'                           : (0x39, 'bytes'),
    'POOL_LENGTH_CM'                          : (0x3a, 'uint16'),
    'THEME_COLOR'                             : (0x3b, 'uint8'),
    'PROFILE_ID_NEXT'                         : (0x3f, 'uint16'),
    'GPS_OVERRIDE'                            : (0x40, 'uint8'),
    'ENABLE_OPTICAL_HR'                       : (0x41, 'bool'),
    'APP_PROFILE'                             : (0x42, 'uint8'),
    'RUNNING_MODE'                            : (0x43, 'uint8'),
    'RACE_LENGTH'                             : (0x44, 'uint16'),
    'TRACK_LENGTH'                            : (0x45, 'uint16'),
    'LAST_INTERACTION_TIME_SEC'               : (0x46, 'time_u32'),
    'AUTO_SET_ENABLED'                        : (0x48, 'bool'),
    'BOLT_BATTERY_STATUS'                     : (0x4a, 'uint8'),
    'SERIAL_NUMBER'                           : (0x4b, 'string'),
    'AUTO_REROUTE'                            : (0x4c, 'bool'),
    'SOUNDS_MASK'                             : (0x4f, 'bytes'),
    'VIBRATIONS_MASK'                         : (0x50, 'bytes'),
    'SCHEDULED_DND_START_TIME_MIN'            : (0x51, 'uint16'),
    'SCHEDULED_DND_END_TIME_MIN'              : (0x52, 'uint16'),
    'DND_MASK'                                : (0x53, 'bytes'),
    'RADAR_CFG'                               : (0x54, 'bytes'),
    'PMS_CFG'                                 : (0x55, 'bytes'),
    'PMS_SESSION_INDEX'                       : (0x56, 'uint8'),
    'BODY_POSITION'                           : (0x57, 'uint8'),
    'SPECIALIZED_AUTH_KEY'                    : (0x58, 'string'),
    'SPECIALIZED_STAGING_URL'                 : (0x59, 'string'),
    'GPS_POS_ASSIST_VALID'                    : (0x5a, 'bool'),
    'UPGRADE_STATE_ROM'                       : (0x5b, 'uint8'),
    'BOLTAPP_WSM_MULTISPORT_ENABLED'          : (0x5c, 'bool'),
    'LOG_LEVEL'                               : (0x5d, 'uint8'),
    'RELEASE_CHANNEL'                         : (0x5e, 'string'),
    '_247_MASK'                               : (0x5f, 'bytes'),
    'GPS_POS_ASSIST_DATA_REQ'                 : (0x60, 'bool'),
    'WORKOUT_PAGE_COLOR_MODE'                 : (0x61, 'uint8'),
    'ENABLED_CLM_TYPES'                       : (0x62, 'bytes'),
    'BUTTON_SQUEEZE_CONFIG'                   : (0x63, 'uint8'),
    'DISPLAY_CFG_HIDE_TITLES'                 : (0x64, 'bool'),
    'WORK_REST_CFG'                           : (0x65, 'bytes'),
    'WORK_REST_AUTO_LAP_ON_INTERVAL'          : (0x66, 'bool'),
    'PLAN_SYNC_STATUS'                        : (0x67, 'bytes'),
    'RACE_RUNNING_CFG'                        : (0x68, 'bytes'),
    'CUSTOM_ALERTS_ENABLED'                   : (0x6a, 'bool'),
    'CUSTOM_ALERTS_PLANNED_WORKOUT_ENABLED'   : (0x6b, 'bool'),
    'LEDS_MASK'                               : (0x6c, 'bytes'),
    'SUPERSAPIENS_ALLOWED'                    : (0x6d, 'bool'),
    'SUPERSAPIENS_STATE'                      : (0x6e, 'uint8'),
    'ROUTE_SYNC_STATUS'                       : (0x6f, 'bytes'),
    'SYNC_REQ_MASK'                           : (0x72, 'bytes'),
    'CLIMB_CFG'                               : (0x73, 'bytes'),
    'CONNECTION_INFO'                         : (0x74, 'bytes'),
    'ACTIVITY_FEEDBACK_ENABLED'               : (0x75, 'bool'),
    'LAUNCH_READY_TO_RIDE'                    : (0x76, 'bool'),
    'AUTO_CONTROL_BIKE_LIGHTS_ENABLED'        : (0x77, 'bool'),
    'WORKOUT_PROFILE_CLOUD_ID'                : (0x78, 'uint32'),
}
CODE_TO_NAME = {code: name for name, (code, _t) in BOLTCFG.items()}

# Keys considered low-risk enough to write without --yes (dev-mode surface).
SAFE_KEYS = {
    'APP_PROFILE', 'LOG_LEVEL', 'RELEASE_CHANNEL',
    'SPECIALIZED_STAGING_URL', 'SPECIALIZED_AUTH_KEY',
}

# APP_PROFILE symbolic values.
APP_PROFILE_ALIASES = {'STD': 0, 'BETA': 1, 'ALPHA': 2, 'DEV': 3, 'FACTORY': 4}


# --------------------------- value encoding ------------------------------------
def _parse_int(s: str) -> int:
    return int(s, 0)  # accepts 0x.., 0b.., decimal


def _parse_bool(s: str) -> bool:
    s = str(s).strip().lower()
    if s in ("1", "true", "yes", "on", "y", "t"):
        return True
    if s in ("0", "false", "no", "off", "n", "f"):
        return False
    raise ValueError(f"not a boolean: {s!r}")


def encode_value(vtype: str, key_name: str, raw: str) -> bytes:
    """Encode a CLI string value into the on-wire bytes for the given type."""
    if vtype == "bool":
        return bytes([1 if _parse_bool(raw) else 0])
    if vtype == "uint8":
        if key_name == "APP_PROFILE" and raw.upper() in APP_PROFILE_ALIASES:
            v = APP_PROFILE_ALIASES[raw.upper()]
        else:
            v = _parse_int(raw)
        if not 0 <= v <= 0xFF:
            raise ValueError(f"uint8 out of range: {v}")
        return bytes([v])
    if vtype == "uint16":
        v = _parse_int(raw)
        if not 0 <= v <= 0xFFFF:
            raise ValueError(f"uint16 out of range: {v}")
        return struct.pack("<H", v)
    if vtype in ("uint32", "time_u32"):
        v = _parse_int(raw)
        if not 0 <= v <= 0xFFFFFFFF:
            raise ValueError(f"uint32 out of range: {v}")
        return struct.pack("<I", v)
    if vtype == "float":
        return struct.pack("<f", float(raw))
    if vtype == "string":
        b = raw.encode("utf-8")
        if len(b) > 255:
            raise ValueError("string max length is 255")
        return bytes([len(b)]) + b
    if vtype == "bytes":
        h = raw.lower().replace("0x", "").replace(" ", "").replace(":", "")
        return bytes.fromhex(h)
    if vtype == "uint16_list":
        items = [_parse_int(x) for x in raw.split(",") if x.strip() != ""]
        out = struct.pack("<H", len(items))
        for x in items:
            if not 0 <= x <= 0xFFFF:
                raise ValueError(f"uint16 list item out of range: {x}")
            out += struct.pack("<H", x)
        return out
    raise ValueError(f"unknown value type: {vtype}")


def resolve_key(key: str):
    """Return (name, code, vtype) for a key given by NAME or numeric code."""
    up = key.upper()
    if up in BOLTCFG:
        code, vtype = BOLTCFG[up]
        return up, code, vtype
    try:
        code = int(key, 0)
    except ValueError:
        raise KeyError(f"unknown config key {key!r} (see: keys)")
    if code in CODE_TO_NAME:
        name = CODE_TO_NAME[code]
        return name, code, BOLTCFG[name][1]
    raise KeyError(f"code 0x{code:02x} is not a known BoltCfg key (see: keys)")


def build_set_packet(code: int, value_bytes: bytes) -> bytes:
    return bytes([PKT_TYPE_BOLTCFG, code]) + value_bytes


def build_query_packet(code: int) -> bytes:
    return bytes([PKT_TYPE_BOLTCFG, code])


# --------------------------- BLE plumbing --------------------------------------
async def scan_elemnt_devices(timeout: float = 10.0) -> list:
    print(f"Scanning for Wahoo ELEMNT devices ({timeout}s)...")
    results = await BleakScanner.discover(timeout=timeout, return_adv=True)
    found = []
    for d, adv in results.values():
        name = d.name or adv.local_name or ""
        if any(name.upper().startswith(p) for p in ELEMNT_NAME_PREFIXES):
            found.append(d)
            print(f"  Found: {name}  [{d.address}]  RSSI={adv.rssi}")
    if not found:
        print("  No ELEMNT devices found. Ensure the unit is powered on and not already")
        print("  connected to a phone (only one BLE central may connect at a time).")
    return found


async def _resolve_address(args):
    """Return a BLEDevice (preferred) or address string. BLEDevice avoids LE Privacy stale-address issues."""
    if args.address:
        # Try to find the live BLEDevice for this address via a quick scan
        devices = await scan_elemnt_devices(timeout=args.timeout)
        for d in devices:
            if d.address.upper() == args.address.upper():
                return d
        return args.address  # fallback to string
    devices = await scan_elemnt_devices(timeout=args.timeout)
    if not devices:
        return None
    if len(devices) == 1:
        print(f"\nUsing {devices[0].name or 'device'} [{devices[0].address}]")
        return devices[0]  # return BLEDevice, not address string
    print("\nMultiple devices found. Specify one with --address/-a.")
    return None


def _find_cfg_char(client):
    for service in client.services:
        for char in service.characteristics:
            if char.uuid.lower() == CHAR_BOLT_CFG.lower():
                return char
    return None


def _dump_wahoo_chars(client, target_uuid=None, target_label=None):
    if target_uuid:
        lbl = f" ({target_label})" if target_label else ""
        print(f"Target characteristic {target_uuid}{lbl} not found on this device.",
              file=sys.stderr)
    wahoo = []
    for service in client.services:
        for char in service.characteristics:
            if "a026" in char.uuid.lower():
                wahoo.append((service.uuid, char.uuid, char.properties))
    if wahoo:
        print(f"  Wahoo (A026xxxx) characteristics present ({len(wahoo)}):")
        for s, c, p in wahoo:
            nm = _wahoo_name(c)
            print(f"    char {c}  {nm:26} [{', '.join(p)}]")
        if _find_char_by_uuid(client, CHAR_BOLT_CFG):
            print("  Note: BCFG (config) IS present -> `enable`/`set`/`query` work here.")
    print("\n  If the target characteristic isn't listed above, it isn't exposed on this")
    print("  connection (bonding gates read/write, not visibility). It may appear on other")
    print("  generations or while the unit is in companion-pairing/setup mode.")


async def send_packets(address, packets, expect_ack=True, read_after=False, timeout=15.0):
    """Connect, subscribe, write each packet, optionally read back. packets: list[bytes]."""
    label = getattr(address, 'address', address)
    print(f"Connecting to {label}...")
    async with BleakClient(address, timeout=timeout) as client:
        if not client.is_connected:
            print("ERROR: Failed to connect.", file=sys.stderr)
            return False
        print(f"Connected: {client.address}")

        # Ensure bonded — required before CCCD subscribe (Noah Clements method).
        # On BlueZ this triggers Numeric Comparison; confirm the passkey on the device.
        try:
            paired = await client.pair(protection_level=2)
            if paired:
                print("  Paired/bonded with device.")
        except Exception as e:
            if "Already" in str(e) or "already" in str(e):
                print("  Already paired.")
            else:
                print(f"  Pair attempt: {e} (may already be bonded)")

        cfg = _find_cfg_char(client)
        if not cfg:
            _dump_wahoo_chars(client, CHAR_BOLT_CFG, "BCFG config")
            return False
        print(f"  Config char: {cfg.uuid}  [{', '.join(cfg.properties)}]")

        last = bytearray()
        got = asyncio.Event()

        def on_notif(_sender, data: bytearray):
            nonlocal last
            last = data
            got.set()

        if "notify" in cfg.properties:
            await client.start_notify(cfg, on_notif)
            await asyncio.sleep(0.4)

        with_resp = "write" in cfg.properties
        ok = True
        for pkt in packets:
            got.clear()
            pretty = " ".join(f"{b:02x}" for b in pkt)
            print(f"  -> write [{pretty}]  ({'resp' if with_resp else 'no-resp'})")
            try:
                await client.write_gatt_char(cfg, pkt, response=with_resp)
            except BleakError as e:
                print(f"     write failed: {e}", file=sys.stderr)
                ok = False
                continue
            if expect_ack:
                try:
                    await asyncio.wait_for(got.wait(), timeout=3.0)
                    print(f"     ACK: {last.hex()}")
                except asyncio.TimeoutError:
                    print("     (no notification within 3s — write may still have applied)")

        if read_after and "read" in cfg.properties:
            data = await client.read_gatt_char(cfg)
            print(f"  read-back: {data.hex()}")

        if "notify" in cfg.properties:
            await client.stop_notify(cfg)
        return ok


def _find_char_by_uuid(client, uuid):
    for service in client.services:
        for char in service.characteristics:
            if char.uuid.lower() == uuid.lower():
                return char
    return None


async def do_shutdown(address, handshake=True, timeout=15.0):
    """Power off an ELEMNT via the WCCP control characteristic (0xE009).

    Mirrors the app: subscribe, capture the device's ConnectionInit (opcode 1) to learn
    the connectionId, reply with ConnectionConfirm [0x06, connId], then write [0x07].
    """
    print(f"Connecting to {address}...")
    async with BleakClient(address, timeout=timeout) as client:
        if not client.is_connected:
            print("ERROR: Failed to connect.", file=sys.stderr)
            return False
        print(f"Connected: {client.address}")
        wccp = _find_char_by_uuid(client, CHAR_BOLT_WCCP)
        if not wccp:
            _dump_wahoo_chars(client, CHAR_BOLT_WCCP, "WAHOO_CONN_CP shutdown")
            return False
        print(f"  WCCP char: {wccp.uuid}  [{', '.join(wccp.properties)}]")

        conn_id = {}
        got_init = asyncio.Event()

        def on_notif(_sender, data: bytearray):
            if data:
                print(f"  <- notify {data.hex()}")
                if data[0] == WCCP_OP_CONNECTION_INIT and len(data) >= 3:
                    conn_id["v"] = data[2]
                    got_init.set()

        if "notify" in wccp.properties:
            await client.start_notify(wccp, on_notif)

        with_resp = "write" in wccp.properties

        if handshake:
            print("  Waiting for WCCP ConnectionInit (up to 3s)...")
            try:
                await asyncio.wait_for(got_init.wait(), timeout=3.0)
            except asyncio.TimeoutError:
                print("  (no ConnectionInit seen — sending shutdown as a bare command)")
            if "v" in conn_id:
                confirm = bytes([WCCP_OP_CONNECTION_CONFIRM, conn_id["v"]])
                print(f"  -> ConnectionConfirm [{confirm.hex()}] (connId={conn_id['v']})")
                await client.write_gatt_char(wccp, confirm, response=with_resp)
                await asyncio.sleep(0.3)

        pkt = bytes([WCCP_OP_SHUTDOWN])
        print(f"  -> SHUTDOWN [{pkt.hex()}]  ({'resp' if with_resp else 'no-resp'})")
        try:
            await client.write_gatt_char(wccp, pkt, response=with_resp)
        except BleakError as e:
            # a successful shutdown often drops the link mid-write; treat as expected
            print(f"  write returned: {e} (device may have powered off)")
        else:
            print("  shutdown packet sent.")

        try:
            if "notify" in wccp.properties:
                await client.stop_notify(wccp)
        except BleakError:
            pass
        return True


# --------------------------- commands ------------------------------------------
async def cmd_scan(args):
    await scan_elemnt_devices(timeout=args.timeout)


def cmd_keys(args):
    flt = (args.filter or "").upper()
    print(f"{'KEY':40} code   type          risk")
    print("-" * 70)
    for name, (code, vtype) in sorted(BOLTCFG.items(), key=lambda kv: kv[1][0]):
        if flt and flt not in name and flt not in vtype.upper():
            continue
        risk = "" if name in SAFE_KEYS else "needs --yes"
        print(f"{name:40} 0x{code:02x}   {vtype:12}  {risk}")
    print("\nUsage: set <KEY|0xNN> <VALUE>   |   query <KEY|0xNN>")
    print("APP_PROFILE values: STD BETA ALPHA DEV FACTORY (or 0-4)")


async def cmd_set(args):
    try:
        name, code, vtype = resolve_key(args.key)
    except KeyError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(2)
    # allow overriding the value type for unknown/experimental encodings
    if args.type:
        vtype = args.type
    try:
        vbytes = encode_value(vtype, name, args.value)
    except (ValueError, struct.error) as e:
        print(f"ERROR: bad value for {name} ({vtype}): {e}", file=sys.stderr)
        sys.exit(2)
    pkt = build_set_packet(code, vbytes)
    print(f"SET {name} (0x{code:02x}, {vtype}) = {args.value!r}")
    if name not in SAFE_KEYS and not args.yes:
        print(f"  WARNING: {name} is outside the known dev-mode-safe set; writing it may")
        print("  misconfigure or brick the unit. Re-run with --yes to proceed.")
        sys.exit(3)
    address = await _resolve_address(args)
    if not address:
        sys.exit(1)
    ok = await send_packets(address, [pkt], expect_ack=True, timeout=args.timeout)
    sys.exit(0 if ok else 1)


async def cmd_query(args):
    try:
        name, code, vtype = resolve_key(args.key)
    except KeyError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(2)
    print(f"QUERY {name} (0x{code:02x}, {vtype})")
    address = await _resolve_address(args)
    if not address:
        sys.exit(1)
    ok = await send_packets(address, [build_query_packet(code)],
                            expect_ack=True, read_after=True, timeout=args.timeout)
    sys.exit(0 if ok else 1)


async def cmd_raw(args):
    h = args.hex.lower().replace("0x", "").replace(" ", "").replace(":", "")
    try:
        pkt = bytes.fromhex(h)
    except ValueError as e:
        print(f"ERROR: bad hex: {e}", file=sys.stderr)
        sys.exit(2)
    if not args.yes:
        print("  WARNING: raw write to the config characteristic. Re-run with --yes.")
        sys.exit(3)
    address = await _resolve_address(args)
    if not address:
        sys.exit(1)
    ok = await send_packets(address, [pkt], expect_ack=True, timeout=args.timeout)
    sys.exit(0 if ok else 1)


async def cmd_enable(args):
    # backward-compatible: set APP_PROFILE (+ optional channel / log level)
    prof = args.profile.upper()
    if prof not in APP_PROFILE_ALIASES:
        print(f"ERROR: unknown profile {args.profile!r}. Use: {' '.join(APP_PROFILE_ALIASES)}",
              file=sys.stderr)
        sys.exit(2)
    packets = [build_set_packet(BOLTCFG['APP_PROFILE'][0],
                                encode_value('uint8', 'APP_PROFILE', prof))]
    print(f"APP_PROFILE = {prof} ({APP_PROFILE_ALIASES[prof]})")
    if args.channel is not None:
        packets.append(build_set_packet(BOLTCFG['RELEASE_CHANNEL'][0],
                                        encode_value('string', 'RELEASE_CHANNEL', args.channel)))
        print(f"RELEASE_CHANNEL = {args.channel}")
    if args.log_level is not None:
        packets.append(build_set_packet(BOLTCFG['LOG_LEVEL'][0],
                                        encode_value('uint8', 'LOG_LEVEL', str(args.log_level))))
        print(f"LOG_LEVEL = {args.log_level}")
    address = await _resolve_address(args)
    if not address:
        sys.exit(1)
    ok = await send_packets(address, packets, expect_ack=True, timeout=args.timeout)
    if ok and APP_PROFILE_ALIASES[prof] >= 3:
        print("\nDeveloper features unlocked. Reboot/reopen the app to see them.")
    sys.exit(0 if ok else 1)


async def cmd_disable(args):
    args.profile, args.channel, args.log_level = "STD", None, None
    await cmd_enable(args)


async def cmd_status(args):
    address = await _resolve_address(args)
    if not address:
        sys.exit(1)
    # read the characteristic + query APP_PROFILE
    await send_packets(address, [build_query_packet(BOLTCFG['APP_PROFILE'][0])],
                       expect_ack=True, read_after=True, timeout=args.timeout)


async def cmd_shutdown(args):
    if not args.yes:
        print("  WARNING: this powers OFF the head unit (WCCP opcode 0x07 on 0xE009).")
        print("  Re-run with --yes to proceed.")
        sys.exit(3)
    address = await _resolve_address(args)
    if not address:
        sys.exit(1)
    ok = await do_shutdown(address, handshake=not args.no_handshake, timeout=args.timeout)
    sys.exit(0 if ok else 1)


async def cmd_info(args):
    address = await _resolve_address(args)
    if not address:
        sys.exit(1)
    print(f"Connecting to {address}...")
    async with BleakClient(address, timeout=args.timeout) as client:
        if not client.is_connected:
            print("ERROR: Failed to connect.", file=sys.stderr)
            sys.exit(1)
        print(f"Connected: {client.address}")
        # identify the unit via Generic Access / Device Information
        for uuid, label in [("00002a00-0000-1000-8000-00805f9b34fb", "name"),
                            ("00002a24-0000-1000-8000-00805f9b34fb", "model"),
                            ("00002a26-0000-1000-8000-00805f9b34fb", "fw_rev"),
                            ("00002a25-0000-1000-8000-00805f9b34fb", "serial")]:
            ch = _find_char_by_uuid(client, uuid)
            if ch and "read" in ch.properties:
                try:
                    val = bytes(await client.read_gatt_char(ch)).decode("utf-8", "replace")
                    print(f"  {label}: {val}")
                except BleakError:
                    pass
        print()
        for service in client.services:
            wchars = [c for c in service.characteristics if "a026" in c.uuid.lower()]
            others = [c for c in service.characteristics if "a026" not in c.uuid.lower()]
            print(f"service {service.uuid}")
            for c in wchars:
                nm = _wahoo_name(c.uuid)
                print(f"    {c.uuid}  {nm:26} [{', '.join(c.properties)}]")
            if others and not wchars:
                for c in others:
                    print(f"    {c.uuid}  {'':26} [{', '.join(c.properties)}]")
        # collect present Wahoo characteristic codes
        present = set()
        for service in client.services:
            for c in service.characteristics:
                code = _char_code(c.uuid)
                if code is not None:
                    present.add(code)

        print("\nAvailable actions on this device (by characteristic present):")
        for code in sorted(present):
            cap = CHAR_CAPS.get(code)
            if cap:
                name, desc, cmds = cap
                print(f"  0x{code:04X} {name:16} {desc}")
        # what the tool can drive right now
        runnable = ["scan", "info", "shutdown"]
        if _char_code(CHAR_BOLT_CFG) in present:
            runnable += ["keys", "enable", "disable", "set", "query", "raw"]
        print(f"\n  Runnable tool commands here: {', '.join(runnable)}")
        if _char_code(CHAR_BOLT_CFG) in present:
            print("  Run `keys` for all 105 config settings you can set/query.")


def main():
    p = argparse.ArgumentParser(
        description="Read/write Wahoo ELEMNT device config over BLE (all 105 BoltCfg keys).",
        epilog="RE'd from com.wahoofitness.boltcompanion v1.77.5.2. Use only on devices you "
               "own or are authorized to test.",
    )
    p.add_argument("-a", "--address", default=None,
                   help="BLE MAC/UUID of the target. If omitted, scans and auto-selects a lone device.")
    p.add_argument("-t", "--timeout", type=float, default=15.0,
                   help="BLE scan/connect timeout seconds (default 15).")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="Scan for nearby Wahoo ELEMNT devices.")
    s.set_defaults(afunc=cmd_scan)

    s = sub.add_parser("keys", help="List all BoltCfg keys, codes, and value types.")
    s.add_argument("filter", nargs="?", default=None, help="substring filter (name or type).")
    s.set_defaults(sfunc=cmd_keys)

    s = sub.add_parser("set", help="Set ANY config key: set <KEY|0xNN> <VALUE>.")
    s.add_argument("key", help="config key name (e.g. APP_PROFILE) or numeric code (0x42).")
    s.add_argument("value", help="value; type-aware (int/0xNN, true/false, float, string, hex bytes, csv list).")
    s.add_argument("--type", default=None,
                   choices=["bool", "uint8", "uint16", "uint32", "time_u32", "float",
                            "string", "bytes", "uint16_list"],
                   help="override the value type (for experimental/unknown encodings).")
    s.add_argument("--yes", action="store_true", help="confirm writing a non-dev-mode key.")
    s.set_defaults(afunc=cmd_set)

    s = sub.add_parser("query", help="Query a config key: query <KEY|0xNN> (2-byte read request).")
    s.add_argument("key", help="config key name or numeric code.")
    s.set_defaults(afunc=cmd_query)

    s = sub.add_parser("raw", help="Write a raw hex packet to the config characteristic.")
    s.add_argument("hex", help="hex bytes, e.g. '01 42 04'.")
    s.add_argument("--yes", action="store_true", help="required to send.")
    s.set_defaults(afunc=cmd_raw)

    s = sub.add_parser("enable", help="Set APP_PROFILE (default FACTORY) [+ --channel / --log-level].")
    s.add_argument("profile", nargs="?", default="FACTORY", help="STD BETA ALPHA DEV FACTORY.")
    s.add_argument("--channel", default=None, help="also set RELEASE_CHANNEL.")
    s.add_argument("--log-level", type=int, default=None, help="also set LOG_LEVEL (0-5).")
    s.set_defaults(afunc=cmd_enable)

    s = sub.add_parser("disable", help="Restore APP_PROFILE to STD.")
    s.set_defaults(afunc=cmd_disable)

    s = sub.add_parser("status", help="Query APP_PROFILE / read current config.")
    s.set_defaults(afunc=cmd_status)

    s = sub.add_parser("info", help="Connect and list all services/characteristics (with Wahoo names).")
    s.set_defaults(afunc=cmd_info)

    s = sub.add_parser("shutdown", help="Power OFF the head unit (WCCP 0x07 on 0xE009).")
    s.add_argument("--yes", action="store_true", help="required — this powers the device off.")
    s.add_argument("--no-handshake", action="store_true",
                   help="skip the WCCP ConnectionInit/Confirm step; send a bare 0x07.")
    s.set_defaults(afunc=cmd_shutdown)

    args = p.parse_args()
    if hasattr(args, "sfunc"):
        args.sfunc(args)
    else:
        try:
            asyncio.run(args.afunc(args))
        except BleakError as e:
            print(f"BLE error: {e}", file=sys.stderr)
            sys.exit(1)
        except KeyboardInterrupt:
            print("\nInterrupted.", file=sys.stderr)
            sys.exit(130)


if __name__ == "__main__":
    main()

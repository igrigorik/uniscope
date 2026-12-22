#!/usr/bin/env python3
"""Redact a captured UniFi fixture corpus for public distribution.

Fixtures are the test oracle for this project, so redaction has two jobs that pull
against each other: remove everything that identifies a household or a third party,
and preserve everything a rule might legitimately assert on.

WHAT IS PRESERVED, deliberately
  - Every numeric telemetry field, untouched. cu_*, rssi, retries, rates, channels,
    widths, byte counters, uptimes. This is the entire value of the corpus. The
    few numbers that are rewritten are not telemetry, and are listed below:
    catalog numbers, coordinates and a network operator's number.
  - Cardinality: same number of clients, radios, neighbours, events.
  - Join integrity: sta[].ap_mac still resolves to a device[].mac, and a device
    name beside a MAC (`last_uplink_name` beside `last_uplink_mac`) still names
    the device that MAC belongs to.
  - BSSID grouping: MACs sharing a 5-octet prefix still share one, and last-octet
    offsets are unchanged, so "this BSSID belongs to that radio" still holds.
  - Grouping by vendor, model and firmware: two clients of one vendor, or two
    devices on one firmware, still share a label. An empty `oui` stays empty.
  - `?` and absent hostnames, so the nameless-client fallback path stays testable.
  - The regulatory country code, as the number the radios report. It decides
    which channels exist.

WHAT IS REWRITTEN
  - Secrets -> the literal string "<redacted>". Key presence and type survive so
    schema assertions still work; the value does not.
  - MAC-shaped values -> locally-administered synthetic space (02:...), assigned
    sequentially by first appearance. Deterministic for a given input, and not
    reversible without that input. No salt, so no committed reversal oracle.
  - Serials -> derived from the mapped MAC, preserving the real relationship.
  - ESSIDs, hostnames, device names, controller-internal ids -> sequential synthetics.
    A device's name is replaced in its own row; wherever the structure says
    "the name of the device with this MAC" (`last_uplink_name` beside
    `last_uplink_mac`, `gw_name` beside `gw_mac`, an event's device or client
    block); and wherever the same text is the whole value under a key that
    holds names (`name`, `*_name`, `id`).
  - Vendor names (`oui`) -> `vendor-N`; model names and codes -> `model-N`;
    firmware, kernel and other version strings -> `version-N`. Together these
    are an inventory of a household's equipment and its patch level.
  - Catalog numbers -> 1, 2, 3... per key. The controller's device-fingerprint
    ids (`dev_id`, `dev_vendor`, `dev_cat`, ...) name the exact product behind
    each client, and `sysid` names a device's model; both are the vendor and
    model names over again, as integers.
  - Wide capability bit masks (`fw_caps`, `wifi_caps`, ...) -> 1, 2, 3... per
    key. Such a mask is a constant of one product on one firmware generation,
    so it can be looked up. A key ending in `caps` is treated this way when
    any value under it is 65,536 or more in magnitude; keys that only ever
    hold small values are kept as they are.
  - Private host addresses -> 192.168.1.10 upwards, in order of first
    appearance. Five addresses are kept as they are, because they are the
    vendor's factory defaults and every subnet value depends on them: the
    network (.0), the gateway (.1), the DHCP pool bounds (.6 and .254) and the
    broadcast address (.255).
  - Public WAN IP -> 198.51.100.N (RFC 5737 documentation range).
  - IPv6 addresses -> sequential synthetics in the same scope (fe80::N link-local,
    fd00::N unique-local, 2001:db8::N otherwise). SLAAC addresses embed the
    interface MAC (EUI-64), so an untouched IPv6 address undoes the MAC rewrite.
  - Hex identifiers of 16+ digits and UUIDs -> sequential synthetics, wherever they
    appear, including inside hostnames such as `<hex>.id.ui.direct` and inside
    key names such as `user-wifi0-wifi0ap0-<wlan id>-tx_bytes`.
  - Colon-separated byte strings longer than a MAC (key fingerprints) and bare
    base64 blobs -> "<redacted>".
  - Auto-generated client names of the form "Vendor xx:yy" -> "client 00:yy"; the
    suffix is two octets of the client's MAC.
  - MAC addresses written without colons (twelve bare hex digits, as in
    `serialno`) or with dashes -> the same synthetic space, in the same spelling.
  - Where the WAN address and the speed-test server were looked up (city,
    country, continent, ISP, provider, timezone, coordinates and their
    accuracy, as numbers or as text) and what adopted a device ->
    "<redacted>" or zero.
  - Names in `antenna_table` -> `model-N`: an antenna option is sold under a
    product name.
  - A device's class (`type` in a device row) -> `class-N`, unless it is one
    of the three role names the API also uses in its own key names
    (`_uptime_by_uap`, `_uptime_by_usw`, `_uptime_by_ugw`): access point,
    switch, gateway. Any other class names a product line. Where the same
    token stands as a whole word in other text, such as a configuration path,
    it is replaced there too, provided it is three characters or longer.
  - `architecture` -> `arch-N`. Beside a port count it narrows a device to a
    hardware generation.

WHAT THIS CANNOT DO
  The corpus is pseudonymized, not anonymized.
  - Labels and lookup keys are removed; the hardware is still described.
    Port counts, media and interface names, PoE standards and budgets, radio
    chains, transmit power limits, antenna gains and storage types are
    telemetry or configuration a rule may read. Someone who knows the
    vendor's range can match them to a product, and for some devices to one
    exact product.
  - Timestamps are kept. They say when the capture was taken and when each
    client roamed.
  - Numbers are not inspected, apart from the catalog numbers, capability
    masks, coordinates and operator number listed above. An identifier stored
    as a number under any other key passes through. So does a name made only
    of digits, unless it sits where the structure marks a name.
  - A device's name is not looked for inside longer text, or under keys that
    do not hold names. A device named like something else that sits under a
    name key (a device called "Default" beside a network called "Default")
    has that text replaced under every name key.
  tests/test_fixtures_redacted.py lists every distinct kind of string the
  corpus holds. A new capture adds to that list, and a person has to read the
  additions: a green run of the guard only says that somebody did.

HOW TO RUN IT
  Over the complete set of captures, never over one new file beside redacted
  ones. MACs, names, labels, UUIDs and hex ids that are already synthetic pass
  through, and new ones are numbered above them, so a second run changes
  nothing. Private addresses, public addresses, catalog numbers, capability
  masks and `_id` values carry no mark that says "already synthetic". They
  are numbered by first appearance, which also changes nothing on a second
  run, but existing files would be renumbered if a new capture were read
  before them.

CONTEXT SENSITIVITY, the part that bites
  `name` carries device identity in device objects and *telemetry* inside
  roams.json parameters blocks, where CHANNEL/SIGNAL_STRENGTH values live under
  a "name" key. A blanket rewrite silently destroys the roam-event RSSI pairs the
  sticky-client rule depends on. Under `name`, a value is therefore rewritten in
  place only in objects that carry a device identity, and never inside
  `parameters`; there, only text known to be a device's name is replaced.

WHY THIS IS VALUE-BASED, NOT KEY-BASED
  Matching on key names alone leaks. The WAN address appears under eleven
  distinct keys -- ip, wan_ip, last_wan_ip, wan1.ip,
  uplink.ip, port_table[].ip, reported_networks[].{ip,address}, geo_info.WAN.address,
  and more -- and the SSID appears as `name` inside both a wlanconf record and a roam
  event's WLAN parameter block. Enumerating keys on a reverse-engineered schema means
  maintaining a table that is wrong the moment the vendor adds a field. So: collect
  sensitive values in a first pass, substitute them everywhere in a second, and treat
  any public IPv4 as sensitive by rule rather than by location. The key lists that
  remain below pick out labels with no shape of their own (a vendor, a model, a
  version, a catalog number); the guard's vocabulary is what catches the label
  under a key these lists do not name.

Usage:  redact-fixtures.py <src-dir> <dst-dir>
"""

import ipaddress
import json
import re
import sys
from pathlib import Path

SECRET_KEYS = {
    "x_passphrase", "x_mesh_psk", "x_mesh_essid", "x_iapp_key", "x_authkey", "x_vwirekey", "x_ssh_password",
    "x_inform_authkey", "password", "radius_secret", "x_mgmt_key", "key_caching", "private_key",
    "syslog_key", "guest_token",
}
# Subscriber/geolocation fields that identify a household or ISP, and what a
# device was adopted with.
GEO_STR_KEYS = {"isp_name", "isp_organization", "city", "region", "postal_code", "timezone", "country_name",
                "country", "continent_code", "cc", "provider", "adopted_by_client"}
# Labels with no shape of their own. Each distinct value becomes `<kind>-N`.
VENDOR_KEYS = {"oui"}
MODEL_KEYS = {"model", "shortname", "model_name", "model_display"}
# Tables whose rows are named after a product option (an antenna's product name).
MODEL_NAME_TABLES = {"antenna_table"}
# Integers that are entries in a vendor catalog: which product a client is,
# which model a device is. Each distinct value becomes 1, 2, 3... per key.
CATALOG_ID_KEYS = {"dev_cat", "dev_family", "dev_id", "dev_vendor", "dev_id_override", "os_name", "os_class",
                   "device_fingerprint_id", "sysid", "board_rev", "manufacturer_id"}
GEO_COORD_KEYS = {"latitude", "longitude", "lat", "lon", "lng", "accuracy"}
ASN_KEYS = {"asn"}
# Keys whose *string* values are opaque controller-internal identifiers.
ID_KEYS = {"_id", "site_id", "device_id", "anon_id", "map_id", "user_id", "upgrade_state_id"}
# A capability bit mask: a key that ends in `caps`, optionally followed by a
# digit. A mask at least this wide is a constant of one product generation.
CAPS_KEY_RE = re.compile(r"(?:^|_)caps\d*$")
WIDE_MASK = 1 << 16
# Objects containing any of these are device/client records, so their `name` is identity.
IDENTITY_MARKERS = {"mac", "ap_mac", "serial", "model"}
# A row that describes one device or one client, as opposed to a port or an
# interface that merely carries a MAC. Its name is replaced wherever it appears.
DEVICE_ROW_MARKERS = {"model", "serial", "oui"}

MAC_RE = re.compile(r"\b([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b")
DASHED_MAC_RE = re.compile(r"(?<![0-9A-Fa-f-])(?:[0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f-])")
# A whole value of twelve hex digits: a MAC written without separators.
# At least one a-f digit, so a twelve-digit decimal counter is left alone. An
# all-decimal MAC is caught only under a key known to hold one (`serial`).
BARE_MAC_RE = re.compile(r"^(?=[0-9]*[A-Fa-f])[0-9A-Fa-f]{12}$")
# Shapes that are sensitive wherever they appear: an e-mail address, a JSON
# Web Token, and PEM-armoured key or certificate material.
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")
PEM_RE = re.compile(r"-----BEGIN [A-Z0-9 ]+-----")
SYNTH_ESSID_RE = re.compile(r"^ssid-(\d+)$")
SERIAL_RE = re.compile(r"^[0-9A-F]{12}$")
SERIAL_KEY_RE = re.compile(r"^[0-9A-Fa-f]{12}$")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
# Eight or more colon-separated bytes: longer than a MAC, so a key fingerprint.
BYTES_RE = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{2}:){7,}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:])")
# Candidate IPv6 text; `ipv6_class` decides whether it really is an address.
IPV6_RE = re.compile(r"(?<![0-9A-Fa-f:.])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![0-9A-Fa-f:.])")
UUID_RE = re.compile(r"(?<![0-9A-Fa-f-])[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}(?![0-9A-Fa-f-])")
# At least one a-f digit: a long run of decimal digits is a counter or a
# timestamp, and rewriting those would destroy telemetry.
HEX_RE = re.compile(r"(?<![0-9A-Fa-f])(?=[0-9]*[A-Fa-f])[0-9A-Fa-f]{16,}(?![0-9A-Fa-f])")
# A whole value that is one base64 token with mixed case and digits: a digest or key.
BLOB_RE = re.compile(r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)[A-Za-z0-9+/]{22,}={0,2}$")
VENDOR_SUFFIX_RE = re.compile(r"^(.*\S) [0-9a-fA-F]{2}:([0-9a-fA-F]{2})$")

NUMERIC_RE = re.compile(r"^-?\d+(?:\.\d+)?$")
LABEL_KINDS = ("client", "device", "vendor", "model", "version", "class", "arch")
SYNTH_LABEL_RE = re.compile(r"^(client|device|vendor|model|version|class|arch)-(\d+)$")
# Device classes that are role names: access point, switch, gateway. The API
# uses them in its own key names (`_uptime_by_uap`, ...), so they say nothing
# about which product a site has.
ROLE_CLASSES = {"uap", "usw", "ugw"}
# A class token shorter than this is replaced only under `type`: as a word in
# other text it would match too much.
MIN_CLASS_WORD = 3
# The vendor's factory-default LAN: network, gateway, DHCP pool bounds, broadcast.
LAN_DEFAULTS = {"192.168.1.0", "192.168.1.1", "192.168.1.6", "192.168.1.254", "192.168.1.255"}
LAN_FIRST_HOST, LAN_LAST_HOST = 10, 249

SYNTH_MAC_PREFIX_RE = re.compile(r"^02:00:00:[0-9a-f]{2}:[0-9a-f]{2}$")
SYNTH_UUID_RE = re.compile(r"^00000000-0000-4000-8000-[0-9a-f]{12}$")
SYNTH_HEX_RE = re.compile(r"^f?0{8,}[0-9a-f]*$")
SYNTH_IPV6_RE = re.compile(r"^(fe80|fd00|2001:db8)::[0-9a-f]{1,8}$")


def ipv6_class(text: str):
    """Return 'fe80', 'fd00' or '2001:db8' when `text` is an IPv6 address, else None.

    A clock time (`08:22:14`) and a MAC are also colon-separated hex, so the text
    must either use `::` compression or carry all eight groups, and must parse.
    """
    if "::" not in text and text.count(":") != 7:
        return None
    try:
        addr = ipaddress.IPv6Address(text)
    except ValueError:
        return None
    if int(addr) >> 64 == 0:
        return None  # `::2`: a pool offset with no network part, not a host address
    if addr.is_link_local:
        return "fe80"
    if addr in ipaddress.IPv6Network("fc00::/7"):
        return "fd00"
    return "2001:db8"

# Well-known public resolvers are kept verbatim. They are not identifying, and a
# future "is DNS sane" rule would be reading exactly these values.
PUBLIC_ALLOW = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9",
                "149.112.112.112", "208.67.222.222", "208.67.220.220"}


def is_private_v4(ip: str) -> bool:
    """True for anything that does not identify a subscriber line."""
    try:
        a, b, c, d = (int(x) for x in ip.split("."))
    except ValueError:
        return True
    if not all(0 <= x <= 255 for x in (a, b, c, d)):
        return True  # not an address; a version string or similar
    return (a == 10 or a == 127 or a == 0 or a >= 224
            or (a == 192 and b == 168) or (a == 172 and 16 <= b <= 31)
            or (a == 169 and b == 254) or (a == 100 and 64 <= b <= 127)
            or (a == 198 and b == 51 and c == 100) or (a == 192 and b == 0 and c == 2)
            or (a == 203 and b == 0 and c == 113))


def is_lan_host(ip: str) -> bool:
    """True for an address inside somebody's private network."""
    try:
        a, b, c, d = (int(x) for x in ip.split("."))
    except ValueError:
        return False
    if not all(0 <= x <= 255 for x in (a, b, c, d)):
        return False
    return (a == 10 or (a == 192 and b == 168) or (a == 172 and 16 <= b <= 31)
            or (a == 169 and b == 254) or (a == 100 and 64 <= b <= 127))


def is_version_key(key: str) -> bool:
    return key == "version" or key.endswith("_version")


def is_free_name(value) -> bool:
    """A name that can be recognized by its text alone: a non-empty string
    that is not a number.

    Numbers are left alone because event parameter blocks keep telemetry
    (channel 40, signal -60) under the same `name` key. A name made only of
    digits is still replaced where the structure marks it as a name.
    """
    return isinstance(value, str) and value != "" and not NUMERIC_RE.match(value)


def is_name_key(key: str) -> bool:
    """A key that holds a name. A device's name found as the whole value
    under any other key is left alone: a device called "auto" must not turn a
    radio's `channel: "auto"` into a label."""
    return key in ("name", "id") or key.endswith("_name")


class Mapper:
    """Sequential, first-appearance-ordered synthetic identities."""

    def __init__(self):
        self.prefix, self.essid, self.ident = {}, {}, {}
        self.pubip = {}
        self.next_prefix = 1
        self.next_essid = 0
        self.v6 = {"fe80": {}, "fd00": {}, "2001:db8": {}}
        self.uuid, self.hexid = {}, {}
        self.next_uuid = self.next_hex = 0
        self.labels = {kind: {} for kind in LABEL_KINDS}
        self.next_label = {kind: 0 for kind in LABEL_KINDS}
        self.catalog = {}      # key -> {catalog number -> small integer}
        self.lan = {}          # private host address -> synthetic address
        self.essids = set()         # text that is some network's name
        self.device_names = set()   # text that is some device's or client's name
        self.name_of_mac = {}       # MAC of a device row -> that row's name
        self.alias = {}             # a device's name as written elsewhere -> its row's name
        self.mask_keys = set()      # capability keys that hold a wide bit mask somewhere
        self.classes = set()        # device classes that name a product line, lower-case
        self.class_re = None        # those classes as whole words, once collected

    def label(self, kind: str, value: str) -> str:
        """`<kind>-N`, numbered by first appearance. A value already of that
        form is kept, and `reserve_synthetic` has moved the counter past it."""
        mo = SYNTH_LABEL_RE.match(value)
        if mo and mo.group(1) == kind:
            return value
        table = self.labels[kind]
        if value not in table:
            self.next_label[kind] += 1
            table[value] = "%s-%d" % (kind, self.next_label[kind])
        return table[value]

    def catalog_id(self, key: str, value: int) -> int:
        table = self.catalog.setdefault(key, {})
        if value not in table:
            table[value] = len(table) + 1
        return table[value]

    def lan_ip(self, value: str) -> str:
        if value in LAN_DEFAULTS:
            return value
        if value not in self.lan:
            host = LAN_FIRST_HOST + len(self.lan)
            if host > LAN_LAST_HOST:
                sys.exit("redact-fixtures: more private host addresses than "
                         f"192.168.1.{LAN_FIRST_HOST}-{LAN_LAST_HOST} can hold")
            self.lan[value] = "192.168.1.%d" % host
        return self.lan[value]

    def ipv6(self, value: str) -> str:
        scope = ipv6_class(value)
        if scope is None or SYNTH_IPV6_RE.match(value):
            return value
        table = self.v6[scope]
        key = value.lower()
        if key not in table:
            table[key] = "%s::%x" % (scope, len(table) + 1)
        return table[key]

    def uuid_id(self, value: str) -> str:
        if SYNTH_UUID_RE.match(value):
            return value
        key = value.lower()
        if key not in self.uuid:
            self.next_uuid += 1
            self.uuid[key] = "00000000-0000-4000-8000-%012x" % self.next_uuid
        return self.uuid[key]

    def hex_id(self, value: str) -> str:
        # Length is preserved so a 24-digit object id still looks like one. The
        # leading `f` keeps this space disjoint from the `_id` synthetics above.
        if SYNTH_HEX_RE.match(value):
            return value
        key = value.lower()
        if key not in self.hexid:
            self.next_hex += 1
            self.hexid[key] = self.next_hex
        return "f" + "%0*x" % (len(value) - 1, self.hexid[key])

    def public_ip(self, value: str) -> str:
        if value not in self.pubip:
            # RFC 5737 documentation range, which is guaranteed never routable.
            self.pubip[value] = "198.51.100.%d" % (len(self.pubip) + 1)
        return self.pubip[value]

    def mac(self, value: str) -> str:
        # Map the 5-octet prefix as a unit; keep the last octet so BSSID-to-radio
        # offsets survive. Eight bits of real data identifies nothing on its own.
        head, _, last = value.lower().rpartition(":")
        if SYNTH_MAC_PREFIX_RE.match(head):
            return value.lower()
        if head not in self.prefix:
            n = self.next_prefix
            self.next_prefix += 1
            self.prefix[head] = "02:%02x:%02x:%02x:%02x" % (
                n >> 24 & 0xFF, n >> 16 & 0xFF, n >> 8 & 0xFF, n & 0xFF)
        return f"{self.prefix[head]}:{last}"

    def reserve_synthetic(self, node):
        """Start numbering above every synthetic MAC prefix, SSID token, label,
        UUID and hex id already in the corpus, in values and in key names.

        Synthetic values pass through unchanged, so an identifier that is
        still real must not be handed a value one of them holds: two devices
        sharing a MAC prefix would silently corrupt every join.
        """
        if isinstance(node, dict):
            for k, v in node.items():
                self.reserve_synthetic(k)
                self.reserve_synthetic(v)
        elif isinstance(node, list):
            for v in node:
                self.reserve_synthetic(v)
        elif isinstance(node, str):
            # Every spelling the redactor rewrites: colons, dashes, and bare.
            spellings = [mo.group(0) for mo in MAC_RE.finditer(node)]
            spellings += [mo.group(0).replace("-", ":") for mo in DASHED_MAC_RE.finditer(node)]
            if SERIAL_KEY_RE.match(node):
                spellings.append(":".join(node[i:i + 2] for i in range(0, 12, 2)))
            for mac in spellings:
                head = mac.lower().rpartition(":")[0]
                if SYNTH_MAC_PREFIX_RE.match(head):
                    n = int(head.replace(":", "")[2:], 16)
                    self.next_prefix = max(self.next_prefix, n + 1)
            token = SYNTH_ESSID_RE.match(node)
            if token:
                self.next_essid = max(self.next_essid, int(token.group(1)))
            label = SYNTH_LABEL_RE.match(node)
            if label:
                kind = label.group(1)
                self.next_label[kind] = max(self.next_label[kind], int(label.group(2)))
            for mo in UUID_RE.finditer(node):
                if SYNTH_UUID_RE.match(mo.group(0)):
                    self.next_uuid = max(self.next_uuid, int(mo.group(0)[-12:], 16))
            for mo in HEX_RE.finditer(node):
                run = mo.group(0).lower()
                if SYNTH_HEX_RE.match(run) and run.startswith("f"):
                    self.next_hex = max(self.next_hex, int(run[1:], 16))

    def _seq(self, table: dict, value: str, fmt: str) -> str:
        if value not in table:
            table[value] = fmt % (len(table) + 1)
        return table[value]

    def essid_token(self, value: str) -> str:
        if value not in self.essid:
            self.next_essid += 1
            self.essid[value] = "ssid-%d" % self.next_essid
        return self.essid[value]

    def respell_mac(self, value: str) -> str:
        """Map a MAC written without colons or with dashes, keeping its spelling."""
        digits = value.replace("-", "")
        mapped = self.mac(":".join(digits[i:i + 2] for i in range(0, 12, 2)))
        out = mapped.replace(":", "-" if "-" in value else "")
        return out.upper() if value.upper() == value else out

    def serial(self, value: str) -> str:
        as_mac = ":".join(value[i:i + 2] for i in range(0, 12, 2))
        return self.mac(as_mac).replace(":", "").upper()


def collect_essids(node, found: set, parent_is_wlan: bool = False):
    """First pass: every string that is used as an SSID anywhere.

    Keyed lookup is fine *here* because we only need to discover the values; the
    substitution that follows is value-based and therefore location-independent.
    """
    if isinstance(node, dict):
        for k, v in node.items():
            # An empty string is a hidden network, not a name. Collecting it
            # would rewrite every empty value in the corpus, under any key.
            if isinstance(v, str) and v and not SYNTH_ESSID_RE.match(v) and (
                    k in ("essid", "ssid", "x_ssid")
                    or (k == "name" and (parent_is_wlan or "wlan_bands" in node))):
                found.add(v)
            collect_essids(v, found, parent_is_wlan or k in ("WLAN", "wlanconf"))
    elif isinstance(node, list):
        for x in node:
            collect_essids(x, found, parent_is_wlan)


def product_class(row: dict):
    """The class of a device row when it names a product line, else None."""
    kind = row.get("type")
    if (isinstance(kind, str) and kind and "model" in row
            and kind.lower() not in ROLE_CLASSES and not SYNTH_LABEL_RE.match(kind)):
        return kind.lower()
    return None


def collect_device_names(node, m: Mapper, in_parameters: bool = False):
    """First pass: the name of every device and client row, the MAC it sits
    beside, which capability keys hold a wide bit mask, and which device
    classes name a product line."""
    if isinstance(node, dict):
        if product_class(node) is not None:
            m.classes.add(product_class(node))
        name = node.get("name")
        if not in_parameters and DEVICE_ROW_MARKERS & node.keys() and isinstance(name, str) and name:
            if is_free_name(name):
                m.device_names.add(name)
            mac = node.get("mac")
            if isinstance(mac, str) and MAC_RE.fullmatch(mac):
                m.name_of_mac[mac.lower()] = name
        for k, v in node.items():
            if (CAPS_KEY_RE.search(k) and isinstance(v, int) and not isinstance(v, bool)
                    and abs(v) >= WIDE_MASK):
                m.mask_keys.add(k)
            collect_device_names(v, m, in_parameters or k == "parameters")
    elif isinstance(node, list):
        for x in node:
            collect_device_names(x, m, in_parameters)


def named_device_mac(row: dict, key: str):
    """The MAC of the device that `row[key]` names, when the row says which.

    Three spellings: `<x>_name` beside `<x>_mac`; `uplink_device_name` beside
    `uplink_mac`; and, in an event's block about a device or a client, `name`
    beside an `id` that is a MAC. Such a block is told apart by carrying a
    `model` or a `hostname`: the blocks for a channel or a signal reading
    also pair `name` with a MAC `id`, and their `name` is the reading.
    """
    if key.endswith("_name"):
        mac = row.get(key[:-len("_name")] + "_mac")
        if mac is None and key == "uplink_device_name":
            mac = row.get("uplink_mac")
    elif key == "name" and ("model" in row or "hostname" in row):
        mac = row.get("id")
    else:
        return None
    return mac.lower() if isinstance(mac, str) and MAC_RE.fullmatch(mac) else None


def collect_aliases(node, m: Mapper, ambiguous: set):
    """Second pass: text written where the structure says "the name of the
    device with this MAC", outside that device's own row, when that text is
    not the row's name.

    The copy itself is replaced by structure, whatever it says. What this
    pass adds is the same text found elsewhere with no MAC beside it (an
    event's console block repeats the gateway's name): it then becomes the
    same synthetic name, not a fresh one that points at no device.

    Text written beside the MACs of two differently named devices means
    neither. Text that is some row's own name keeps meaning that row; `redact`
    looks a name up among the rows' names first.
    """
    if isinstance(node, dict):
        for k, v in node.items():
            mac = named_device_mac(node, k) if is_free_name(v) else None
            if mac is not None:
                canonical = m.name_of_mac.get(mac)
                if canonical is None:
                    m.device_names.add(v)
                elif v != canonical and m.alias.setdefault(v, canonical) != canonical:
                    ambiguous.add(v)
            collect_aliases(v, m, ambiguous)
    elif isinstance(node, list):
        for x in node:
            collect_aliases(x, m, ambiguous)


def scrub_shapes(s: str, m: Mapper) -> str:
    """Rewrite every identifier that is recognizable by its shape alone."""
    s = EMAIL_RE.sub("user@example.invalid", s)
    # Fingerprints first: MAC_RE would otherwise rewrite them six bytes at a time
    # and leave the tail in place.
    s = BYTES_RE.sub("<redacted>", s)
    s = MAC_RE.sub(lambda mo: m.mac(mo.group(0)), s)
    s = DASHED_MAC_RE.sub(lambda mo: m.respell_mac(mo.group(0)), s)
    s = IPV6_RE.sub(lambda mo: m.ipv6(mo.group(0)), s)
    s = UUID_RE.sub(lambda mo: m.uuid_id(mo.group(0)), s)
    s = HEX_RE.sub(lambda mo: m.hex_id(mo.group(0)), s)

    def ipv4(mo):
        ip = mo.group(0)
        if ip in PUBLIC_ALLOW:
            return ip
        if is_lan_host(ip):
            return m.lan_ip(ip)
        # Loopback, netmasks, documentation ranges, and dotted text that is
        # not an address at all.
        return ip if is_private_v4(ip) else m.public_ip(ip)

    s = IPV4_RE.sub(ipv4, s)
    if m.class_re is not None:
        s = m.class_re.sub(lambda mo: m.label("class", mo.group(0).lower()), s)
    return s


def scrub_string(s: str, m: Mapper, essids: set) -> str:
    if s in essids:
        return m.essid_token(s)
    if BARE_MAC_RE.match(s):
        return m.respell_mac(s)
    if BLOB_RE.match(s) or PEM_RE.search(s) or JWT_RE.search(s):
        return "<redacted>"
    return scrub_shapes(s, m)


def is_row_mac(row: dict, value: str) -> bool:
    """Whether `value` is the row's own `mac` written without colons.

    All twelve digits are compared. Matching on the last octet alone would
    take an unrelated serial for the MAC one time in 256.
    """
    mac = row.get("mac")
    return (isinstance(mac, str) and MAC_RE.fullmatch(mac) is not None
            and mac.replace(":", "").lower() == value.lower())


def redact(node, m: Mapper, essids: set, in_parameters: bool = False, parent: str = ""):
    """`parent` is the key this node sits under; rows of a list inherit it."""
    if isinstance(node, dict):
        is_device = bool(IDENTITY_MARKERS & node.keys())
        out = {}
        for key, v in node.items():
            # An identifier can sit inside a key's name. Rules below are chosen
            # by the key as the controller wrote it; the output carries the
            # rewritten spelling.
            k, out_key = key, scrub_shapes(key, m)
            if out_key in out:
                sys.exit("redact-fixtures: two keys of one object become the same key once "
                         "their identifiers are rewritten")
            if k in SECRET_KEYS:
                value = "<redacted>"
            elif k in GEO_STR_KEYS and isinstance(v, str):
                value = "<redacted>"
            elif k == "country_code" and isinstance(v, str):
                # Where the WAN address was looked up. The regulatory code the
                # radios report is a number, and is kept.
                value = "<redacted>"
            elif k in GEO_COORD_KEYS and isinstance(v, (int, float)) and not isinstance(v, bool):
                value = 0.0
            elif k in GEO_COORD_KEYS and isinstance(v, str) and v:
                value = "<redacted>"
            elif k in ASN_KEYS and isinstance(v, int):
                value = 64496  # RFC 5398 documentation ASN
            elif k in ID_KEYS and isinstance(v, str):
                value = m._seq(m.ident, v, "%024x")
            elif k in VENDOR_KEYS and isinstance(v, str) and v:
                value = m.label("vendor", v)
            elif isinstance(v, str) and v and (
                    k in MODEL_KEYS or (k == "name" and parent in MODEL_NAME_TABLES)):
                value = m.label("model", v)
            elif is_version_key(k) and isinstance(v, str) and any(c.isdigit() for c in v):
                value = m.label("version", v)
            elif (k in CATALOG_ID_KEYS and isinstance(v, int) and not isinstance(v, bool)
                  and v > 0):
                # Zero and negative values are the vendor's "unknown", not an entry.
                value = m.catalog_id(k, v)
            elif (k in m.mask_keys and isinstance(v, int) and not isinstance(v, bool)
                  and v != 0):
                value = m.catalog_id(k, v)
            elif k == "type" and product_class(node) is not None:
                value = m.label("class", product_class(node))
            elif k == "architecture" and isinstance(v, str) and v:
                value = m.label("arch", v)
            elif k == "hostname" and isinstance(v, str) and v != "?":
                value = m.label("client", v)
            elif k == "serial" and isinstance(v, str) and SERIAL_RE.match(v):
                value = m.serial(v)
            elif (k == "serialno" and isinstance(v, str) and SERIAL_KEY_RE.match(v)
                  and not is_row_mac(node, v)):
                value = m.respell_mac(v)
            elif k == "name" and isinstance(v, str) and is_device and not in_parameters:
                value = m.label("device", v)
            elif isinstance(v, str) and v and named_device_mac(node, k) is not None:
                # The structure says this is the name of the device with that
                # MAC, so it is replaced whatever it is made of.
                row_name = m.name_of_mac.get(named_device_mac(node, k))
                if row_name is not None:
                    value = m.label("device", row_name)
                elif VENDOR_SUFFIX_RE.match(v):
                    value = VENDOR_SUFFIX_RE.sub(r"client 00:\2", v)
                else:
                    value = m.label("device", v)
            elif is_name_key(k) and is_free_name(v) and (v in m.device_names or v in m.alias):
                # A device's name with no MAC beside it, under a key that holds names.
                value = m.label("device", v if v in m.device_names else m.alias[v])
            elif (isinstance(v, str) and SERIAL_KEY_RE.match(v) and k != "serial"
                  and (k == "serialno" or BARE_MAC_RE.match(v))
                  and is_row_mac(node, v)):
                # A serial that is the row's own MAC without colons: keep the
                # two in step by deriving it from the row's mapped MAC.
                digits = m.mac(node["mac"]).replace(":", "")
                value = digits.upper() if v.upper() == v else digits
            elif k == "name" and isinstance(v, str) and VENDOR_SUFFIX_RE.match(v):
                value = VENDOR_SUFFIX_RE.sub(r"client 00:\2", v)
            else:
                value = redact(v, m, essids, in_parameters or k == "parameters", k)
            out[out_key] = value
        return out
    if isinstance(node, list):
        return [redact(x, m, essids, in_parameters, parent) for x in node]
    if isinstance(node, str):
        return scrub_string(node, m, essids)
    return node


def redact_corpus(parsed: dict):
    """Redact a whole corpus: `{file name: parsed JSON}` in; the same shape
    out, with the mapper that did it.

    One mapper serves every file, so an identifier gets the same replacement
    wherever it appears and joins across files survive. Files are read in name
    order; the numbering of anything sequential follows from that.
    """
    mapper = Mapper()
    ordered = [parsed[name] for name in sorted(parsed)]
    for data in ordered:
        collect_essids(data, mapper.essids)
        mapper.reserve_synthetic(data)
        collect_device_names(data, mapper)
    ambiguous: set = set()
    for data in ordered:
        collect_aliases(data, mapper, ambiguous)
    for text in ambiguous:
        del mapper.alias[text]
        mapper.device_names.add(text)
    words = sorted((c for c in mapper.classes if len(c) >= MIN_CLASS_WORD), key=len, reverse=True)
    if words:
        mapper.class_re = re.compile(
            r"(?i)(?<![A-Za-z0-9])(?:%s)(?![A-Za-z0-9])" % "|".join(map(re.escape, words)))
    redacted = {name: redact(parsed[name], mapper, mapper.essids) for name in sorted(parsed)}
    return redacted, mapper


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 2
    src, dst = Path(sys.argv[1]), Path(sys.argv[2])
    dst.mkdir(parents=True, exist_ok=True)

    parsed = {p.name: json.loads(p.read_text()) for p in sorted(src.glob("*.json"))}
    redacted, mapper = redact_corpus(parsed)
    print(f"discovered {len(mapper.essids)} distinct ssid values")
    for name, data in redacted.items():
        (dst / name).write_text(json.dumps(data, indent=1, sort_keys=False) + "\n")
        print(f"  {name}")
    labels = ", ".join(f"{len(mapper.labels[kind])} {kind} labels" for kind in LABEL_KINDS)
    print(f"mapped: {len(mapper.prefix)} mac prefixes, {len(mapper.essid)} essids, {labels}, "
          f"{len(mapper.alias)} device-name copies, "
          f"{sum(len(t) for t in mapper.catalog.values())} catalog numbers, "
          f"{len(mapper.lan)} private addresses, "
          f"{len(mapper.ident)} ids, {len(mapper.pubip)} public ips, "
          f"{sum(len(t) for t in mapper.v6.values())} ipv6 addresses, "
          f"{len(mapper.uuid)} uuids, {len(mapper.hexid)} hex ids")
    return 0


if __name__ == "__main__":
    sys.exit(main())

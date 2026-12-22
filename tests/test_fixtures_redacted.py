#!/usr/bin/env python3
"""Standing guard on the public fixture corpus.

This asserts *positive properties* of the redacted files rather than diffing against
the private originals, so it runs anywhere, including CI, without the source data.

The corpus is a real home network. If a future capture is added without passing it
through tools/redact-fixtures.py, this fails loudly. Committing an unredacted capture
publishes a WPA2 pre-shared key, a subscriber's public IP, and -- the part that is
not ours to trade away -- a couple of hundred geolocatable neighbour BSSIDs.

What a green run means: every check below held. It does not mean the corpus is
anonymous. Port counts, radio capabilities and timestamps still describe the
equipment and the moment. A number is only inspected under the keys listed as
catalog numbers, capability masks and coordinates, so a name made only of
digits passes unless it sits where the structure marks a name.

No failure message prints the value it objects to.

Five checks on the corpus, because each one alone has a blind spot:
  1. Key rules: named secret, subscriber, label and id fields hold a synthetic
     value, and so does every place where the structure marks a device's name.
  2. Shape rules: nothing in a value *or in a key's name* looks like an identifier
     unless it is in the synthetic space. Key rules cannot see an identifier under
     a key nobody listed; an IPv6 address that embeds a MAC is the standing example.
  3. Sequence rules: catalog numbers are exactly 1..n per key and private host
     addresses are exactly one unbroken block. Neither has a shape that says
     "synthetic", but a real capture is never numbered like that.
  4. Vocabulary: every distinct kind of text in the corpus, in values and in key
     names, is listed in tests/fixtures-vocabulary.txt. Shape rules cannot see a
     name that looks like nothing in particular; this makes any new kind of text
     fail until a person has read it and added it.
  5. Fixed point: re-running the redactor over the corpus changes nothing. Whatever
     the redactor would still rewrite has, by definition, not been redacted.
Two more run on made-up data, so they do not depend on what the corpus happens to
contain: the redactor is given small captures with a known right answer, and each
rule above is given a value it must reject. A last check scans the tracked sources
for MAC literals outside the placeholder prefixes, since a test can paste an
identifier the corpus no longer contains.

Run:  python3 tests/test_fixtures_redacted.py [fixture-dir]
          [--show-unvetted]      print the kinds of text the vocabulary lacks
          [--write-vocabulary]   rewrite the vocabulary from the corpus; then
                                 read the diff, because that is the review
"""

import copy
import importlib.util
import ipaddress
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_FIXTURES = ROOT / "tests" / "fixtures"
VOCABULARY = ROOT / "tests" / "fixtures-vocabulary.txt"

SECRET_KEYS = {
    "x_passphrase", "x_mesh_psk", "x_mesh_essid", "x_iapp_key", "x_authkey", "x_vwirekey", "x_ssh_password",
    "x_inform_authkey", "x_mgmt_key", "key_caching", "password", "radius_secret", "private_key",
    "syslog_key", "guest_token",
}
GEO_STR_KEYS = {"isp_name", "isp_organization", "city", "region", "postal_code", "timezone", "country_name",
                "country", "continent_code", "cc", "provider", "adopted_by_client"}
GEO_COORD_KEYS = {"latitude", "longitude", "lat", "lon", "lng", "accuracy"}
ASN_KEYS = {"asn"}
VENDOR_KEYS = {"oui"}
MODEL_KEYS = {"model", "shortname", "model_name", "model_display"}
MODEL_NAME_TABLES = {"antenna_table"}
CATALOG_ID_KEYS = {"dev_cat", "dev_family", "dev_id", "dev_vendor", "dev_id_override", "os_name", "os_class",
                   "device_fingerprint_id", "sysid", "board_rev", "manufacturer_id"}
# Keys whose string values are controller-internal ids.
ID_KEYS = {"_id", "site_id", "device_id", "anon_id", "map_id", "user_id", "upgrade_state_id"}
# What the redactor writes: a small counter, zero-padded to 24 hex digits.
ID_OK = re.compile(r"^0{16}[0-9a-f]{8}$")
# A dict with any of these describes a device, a client, or a part of one.
IDENTITY_MARKERS = {"mac", "ap_mac", "serial", "model"}
DEVICE_OK = re.compile(r"^device-\d+$")
# Device classes that are role names: access point, switch, gateway. The API
# uses them in its own key names (`_uptime_by_uap`, ...). Any other class
# names a product line.
ROLE_CLASSES = {"uap", "usw", "ugw"}
CLASS_OK = re.compile(r"^class-\d+$")
ARCH_OK = re.compile(r"^arch-\d+$")
# A capability bit mask this wide is a constant of one product generation.
CAPS_KEY_RE = re.compile(r"(?:^|_)caps\d*$")
WIDE_MASK = 1 << 16
MAC_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
HOSTNAME_OK = re.compile(r"^(client-\d+|\?)$")
ESSID_OK = re.compile(r"^ssid-\d+$")
VENDOR_OK = re.compile(r"^vendor-\d+$")
MODEL_OK = re.compile(r"^model-\d+$")
VERSION_OK = re.compile(r"^version-\d+$")

PUBLIC_ALLOW = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9",
                "149.112.112.112", "208.67.222.222", "208.67.220.220"}
# The vendor's factory-default LAN: network, gateway, DHCP pool bounds, broadcast.
LAN_DEFAULTS = {"192.168.1.0", "192.168.1.1", "192.168.1.6", "192.168.1.254", "192.168.1.255"}
LAN_FIRST_HOST = 10

SYNTH_MAC = "02:00:00:"
DASHED_MAC_RE = re.compile(r"(?<![0-9A-Fa-f-])(?:[0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f-])")
# Shapes that are sensitive wherever they appear: an e-mail address, a JSON
# Web Token, and PEM-armoured key or certificate material.
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")
PEM_RE = re.compile(r"-----BEGIN [A-Z0-9 ]+-----")
# At least one a-f digit, so a twelve-digit decimal counter is left alone. An
# all-decimal MAC is caught only under a key known to hold one (`serial`).
BARE_MAC_RE = re.compile(r"^(?=[0-9]*[A-Fa-f])[0-9A-Fa-f]{12}$")
BYTES_RE = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{2}:){7,}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:])")
IPV6_RE = re.compile(r"(?<![0-9A-Fa-f:.])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![0-9A-Fa-f:.])")
IPV6_OK = re.compile(r"^(fe80|fd00|2001:db8)::[0-9a-f]{1,8}$")
UUID_RE = re.compile(r"(?<![0-9A-Fa-f-])[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}(?![0-9A-Fa-f-])")
UUID_OK = re.compile(r"^00000000-0000-4000-8000-[0-9a-f]{12}$")
# At least one a-f digit: a long run of decimal digits is a counter or a
# timestamp, and rewriting those would destroy telemetry.
HEX_RE = re.compile(r"(?<![0-9A-Fa-f])(?=[0-9]*[A-Fa-f])[0-9A-Fa-f]{16,}(?![0-9A-Fa-f])")
HEX_OK = re.compile(r"^f?0{8,}[0-9a-f]*$")
BLOB_RE = re.compile(r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)[A-Za-z0-9+/]{22,}={0,2}$")
# An auto-generated client name: some words, then two octets of the client's MAC.
VENDOR_SUFFIX_RE = re.compile(r"^.*\S [0-9a-fA-F]{2}:[0-9a-fA-F]{2}$")
CLIENT_LABEL_RE = re.compile(r"^client 00:[0-9a-f]{2}$")
# An IPv6 pool offset such as `::2`: no network part, so not a host address.
POOL_OFFSET_RE = re.compile(r"(?<![0-9A-Fa-f:.])::[0-9a-f]{1,4}(?![0-9A-Fa-f:.])")
NUMBER_RE = re.compile(r"\d+(?:\.\d+)*")

# MAC prefixes that tests and docs may use as placeholders. Anything else in a
# tracked source file is treated as a real device address.
PLACEHOLDER_OUIS = {"02:00:00", "aa:bb:cc", "aa:11:22", "11:22:33", "de:ad:be",
                    "99:99:99", "00:00:00", "ff:ff:ff"}


def is_version_key(key: str) -> bool:
    return key == "version" or key.endswith("_version")


def is_host_ipv6(text: str) -> bool:
    """True for an IPv6 host address; false for clock times, MACs and `::2` offsets."""
    if "::" not in text and text.count(":") != 7:
        return False
    try:
        return int(ipaddress.IPv6Address(text)) >> 64 != 0
    except ValueError:
        return False


def is_private_or_doc(ip: str) -> bool:
    try:
        a, b, c, _ = (int(x) for x in ip.split("."))
    except ValueError:
        return True
    return (a in (10, 127, 0) or a >= 224
            or (a == 192 and b == 168) or (a == 172 and 16 <= b <= 31)
            or (a == 169 and b == 254) or (a == 100 and 64 <= b <= 127)
            or (a == 198 and b == 51 and c == 100)
            or (a == 192 and b == 0 and c == 2) or (a == 203 and b == 0 and c == 113))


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


def names_a_device(row: dict, key: str) -> bool:
    """Whether the structure says `row[key]` is the name of a device or a
    client: `<x>_name` beside `<x>_mac`, `uplink_device_name` beside
    `uplink_mac`, or `name` beside a MAC `id` in a block that also carries a
    `model` or a `hostname`."""
    if key.endswith("_name"):
        mac = row.get(key[:-len("_name")] + "_mac")
        if mac is None and key == "uplink_device_name":
            mac = row.get("uplink_mac")
    elif key == "name" and ("model" in row or "hostname" in row):
        mac = row.get("id")
    else:
        return False
    return isinstance(mac, str) and MAC_RE.fullmatch(mac) is not None


def template(text: str) -> str:
    """The kind of text a string is: the string with every identifier shape and
    every number replaced by a placeholder.

    `Port 3` and `Port 8` are one kind (`Port <n>`); so are any two MACs. What
    is left after the placeholders is the wording, and wording is what a name
    with no recognizable shape consists of.
    """
    if CLIENT_LABEL_RE.match(text):
        return "client 00:<octet>"
    if BARE_MAC_RE.match(text):
        return "<hex>"
    text = BYTES_RE.sub("<bytes>", text)
    text = MAC_RE.sub("<mac>", text)
    text = DASHED_MAC_RE.sub("<mac>", text)
    text = UUID_RE.sub("<uuid>", text)
    text = IPV6_RE.sub(lambda mo: "<ip-six>" if is_host_ipv6(mo.group(0)) else mo.group(0), text)
    text = POOL_OFFSET_RE.sub("::<offset>", text)
    text = HEX_RE.sub("<hex>", text)
    text = IPV4_RE.sub("<ip-four>", text)
    return NUMBER_RE.sub("<n>", text)


class Audit:
    """What one pass over a corpus found."""

    def __init__(self, vocabulary=None):
        self.vocabulary = vocabulary  # None: no kind of text is vetted
        self.failures = []
        self.catalog = {}     # catalog key -> the positive integers under it
        self.lan = set()      # private host addresses
        self.templates = {}   # kind of text -> where it was first seen

    def check_text(self, text: str, where: str):
        """Shape rules, and the kind of text. `text` is a value or a key's name."""
        fail = self.failures.append
        self.templates.setdefault(template(text), where)
        if BLOB_RE.match(text):
            fail(f"{where}: base64 blob (digest or key material)")
        if PEM_RE.search(text):
            fail(f"{where}: PEM-armoured key or certificate")
        if JWT_RE.search(text):
            fail(f"{where}: JSON Web Token")
        for address in EMAIL_RE.findall(text):
            if address != "user@example.invalid":
                fail(f"{where}: e-mail address")
        if BYTES_RE.search(text):
            fail(f"{where}: byte string longer than a MAC (key fingerprint)")
        for mac in MAC_RE.findall(BYTES_RE.sub("", text)):
            if not mac.lower().startswith(SYNTH_MAC):
                fail(f"{where}: MAC outside the synthetic {SYNTH_MAC} space")
        for mac in DASHED_MAC_RE.findall(text):
            if not mac.lower().startswith("02-00-00-"):
                fail(f"{where}: dash-separated MAC outside the synthetic space")
        if BARE_MAC_RE.match(text) and not text.lower().startswith("020000"):
            fail(f"{where}: twelve bare hex digits (a MAC or serial without separators)")
        for candidate in IPV6_RE.findall(text):
            if is_host_ipv6(candidate) and not IPV6_OK.match(candidate):
                eui64 = "ff:fe" in candidate.lower()
                fail(f"{where}: IPv6 host address" + (" embedding a MAC (EUI-64)" if eui64 else ""))
        for uuid in UUID_RE.findall(text):
            if not UUID_OK.match(uuid):
                fail(f"{where}: UUID outside the synthetic space")
        for run in HEX_RE.findall(text):
            if not HEX_OK.match(run):
                fail(f"{where}: {len(run)}-digit hex identifier outside the synthetic space")
        for ip in IPV4_RE.findall(text):
            if is_lan_host(ip):
                if ip not in LAN_DEFAULTS:
                    self.lan.add(ip)
            elif not is_private_or_doc(ip) and ip not in PUBLIC_ALLOW:
                fail(f"{where}: routable public IP")

    def shown(self, key: str) -> str:
        """How a key is written in a path. A controller keys some tables by an
        identifier or a name, so a path spells out a key only as its kind of
        text, and only when that kind is one somebody read and listed."""
        kind = template(key)
        return kind if self.vocabulary is not None and kind in self.vocabulary else "<key>"

    def walk(self, node, path, parent="", in_parameters=False):
        """`path` starts with the file's name. `parent` is the key `node` sits
        under; rows of a list inherit it. `in_parameters` is true inside an
        event's `parameters`, where `name` also holds readings."""
        # No message below prints a value it objects to, and no path spells
        # out an unvetted key: this output lands in CI logs, and a rejected
        # capture must not be published by its rejection.
        fail = self.failures.append
        if isinstance(node, dict):
            describes_device = bool(IDENTITY_MARKERS & node.keys())
            for k, v in node.items():
                here = f"{path}.{self.shown(k)}"
                self.check_text(k, f"{path}: the name of a key")
                text = v if isinstance(v, str) else None
                number = v if isinstance(v, (int, float)) and not isinstance(v, bool) else None
                if k in SECRET_KEYS and v != "<redacted>":
                    fail(f"{here}: secret key not redacted")
                if k in GEO_STR_KEYS and text is not None and text != "<redacted>":
                    fail(f"{here}: subscriber/geo field not redacted")
                if k == "country_code" and text is not None and text != "<redacted>":
                    fail(f"{here}: country of the WAN address not redacted")
                if k in GEO_COORD_KEYS and ((number is not None and number != 0)
                                            or (text is not None and text not in ("", "<redacted>"))):
                    fail(f"{here}: geo coordinate or accuracy not zeroed")
                if k in ASN_KEYS and isinstance(v, int) and v not in (0, 64496):
                    fail(f"{here}: subscriber ASN is not the documentation ASN 64496")
                if (k in ("serial", "serialno") and text is not None
                        and re.fullmatch(r"[0-9A-Fa-f]{12}", text) and not text.startswith("020000")):
                    fail(f"{here}: hardware serial outside the synthetic space")
                if k in ID_KEYS and text is not None and not ID_OK.match(text):
                    fail(f"{here}: controller-internal id is not synthetic")
                if k == "hostname" and text is not None and not HOSTNAME_OK.match(text):
                    fail(f"{here}: hostname is not synthetic")
                if k in ("essid", "ssid") and text and not ESSID_OK.match(text):
                    fail(f"{here}: essid is not synthetic")
                if k in VENDOR_KEYS and text and not VENDOR_OK.match(text):
                    fail(f"{here}: vendor name is not synthetic")
                if (text and not MODEL_OK.match(text)
                        and (k in MODEL_KEYS or (k == "name" and parent in MODEL_NAME_TABLES))):
                    fail(f"{here}: model name is not synthetic")
                if (is_version_key(k) and text is not None and any(c.isdigit() for c in text)
                        and not VERSION_OK.match(text)):
                    fail(f"{here}: version string is not synthetic")
                if (k == "type" and text and "model" in node
                        and text.lower() not in ROLE_CLASSES and not CLASS_OK.match(text)):
                    fail(f"{here}: device class names a product line")
                if k == "architecture" and text and not ARCH_OK.match(text):
                    fail(f"{here}: hardware architecture is not synthetic")
                if k in CATALOG_ID_KEYS and isinstance(v, int) and number is not None and v > 0:
                    self.catalog.setdefault(k, set()).add(v)
                if (CAPS_KEY_RE.search(k) and isinstance(v, int) and number is not None
                        and abs(v) >= WIDE_MASK):
                    fail(f"{here}: wide capability bit mask, a constant of one product generation")
                if k == "name" and text and describes_device and not in_parameters:
                    if not DEVICE_OK.match(text):
                        fail(f"{here}: device row name is not synthetic")
                elif text and names_a_device(node, k):
                    if not (DEVICE_OK.match(text) or CLIENT_LABEL_RE.match(text)):
                        fail(f"{here}: copy of a device's name is not synthetic")
                if (k == "name" and text is not None and VENDOR_SUFFIX_RE.match(text)
                        and not CLIENT_LABEL_RE.match(text)):
                    fail(f"{here}: client name carries a vendor name or two MAC octets")
                self.walk(v, here, k, in_parameters or k == "parameters")
        elif isinstance(node, list):
            for i, x in enumerate(node):
                self.walk(x, f"{path}[{i}]", parent, in_parameters)
        elif isinstance(node, str):
            self.check_text(node, path)

    def finish(self):
        """Rules about the corpus as a whole."""
        fail, vocabulary = self.failures.append, self.vocabulary
        for key, values in sorted(self.catalog.items()):
            if values != set(range(1, len(values) + 1)):
                fail(f"corpus: {len(values)} distinct catalog number(s) under `{key}` are not "
                     f"exactly 1..{len(values)}, so they are not all synthetic")
        block = {f"192.168.1.{LAN_FIRST_HOST + i}" for i in range(len(self.lan))}
        if self.lan != block:
            fail(f"corpus: {len(self.lan - block)} private host address(es) lie outside the block "
                 f"192.168.1.{LAN_FIRST_HOST}-{LAN_FIRST_HOST + len(self.lan) - 1} that "
                 f"{len(self.lan)} synthetic addresses fill")
        if vocabulary is not None:
            for kind, where in sorted(self.templates.items(), key=lambda item: item[1]):
                if kind not in vocabulary:
                    fail(f"{where}: a kind of text that is not in {VOCABULARY.name}")


def audit_corpus(parsed: dict, vocabulary) -> Audit:
    """Key, shape, sequence and vocabulary rules over `{file name: parsed JSON}`."""
    audit = Audit(vocabulary)
    for name in sorted(parsed):
        audit.walk(parsed[name], name)
    audit.finish()
    return audit


def check_corpus(parsed: dict, vocabulary, exact: bool) -> Audit:
    """Every rule the corpus must satisfy. `main` and the self-test both call
    this, so a rule dropped from here is a rule the self-test sees missing.

    `exact` also rejects a vocabulary that lists text the corpus does not
    hold: a list wider than the corpus vets text nobody read.
    """
    audit = audit_corpus(parsed, vocabulary)
    if exact:
        stale = len(vocabulary - set(audit.templates))
        if stale:
            audit.failures.append(f"{VOCABULARY.name}: {stale} listed kind(s) of text no longer "
                                  "occur in the corpus; a list wider than the corpus vets text "
                                  "nobody read")
    check_fixed_point(parsed, audit.failures)
    return audit


def load_vocabulary():
    """The vetted kinds of text, one JSON string per line. None when there is no file."""
    if not VOCABULARY.is_file():
        return None
    lines = VOCABULARY.read_text(encoding="utf-8").splitlines()
    return {json.loads(line) for line in lines if line.strip() and not line.startswith("#")}


def write_vocabulary(kinds):
    header = (
        "# Every distinct kind of text in tests/fixtures/*.json, one JSON string per line:\n"
        "# string values and the names of keys alike. A kind is the text with its\n"
        "# identifiers and numbers replaced by placeholders.\n"
        "# tests/test_fixtures_redacted.py fails when the corpus holds a kind that is not\n"
        "# listed here, or this lists one the corpus no longer holds. Adding a line says:\n"
        "# a person read this text and it names no household, no person and no product\n"
        "# the household owns.\n"
    )
    body = "".join(json.dumps(kind) + "\n" for kind in sorted(kinds))
    with open(VOCABULARY, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(header + body)


def load_redactor():
    spec = importlib.util.spec_from_file_location("redactor", ROOT / "tools" / "redact-fixtures.py")
    redactor = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(redactor)
    return redactor


def check_redactor_on_made_up_captures(failures):
    """Give the redactor small captures with a known right answer.

    Made up, so the result does not depend on what the committed fixtures
    happen to contain. Each case has a control beside it.
    """
    redactor = load_redactor()

    def run(corpus):
        parsed = {"%02d.json" % i: data for i, data in enumerate(corpus)}
        redacted, _ = redactor.redact_corpus(parsed)
        return [redacted[name] for name in sorted(redacted)]

    def expect(condition, what):
        if not condition:
            failures.append(f"redactor self-test: {what}")

    # A synthetic MAC already in the corpus, in each spelling, beside a real
    # one that has yet to be mapped: the new one must get a prefix of its own.
    for kept, new in (("02:00:00:00:01:aa", "aa:bb:cc:dd:ee:aa"),
                      ("02-00-00-00-01-aa", "aa-bb-cc-dd-ee-aa"),
                      ("0200000001aa", "aabbccddeeaa")):
        out = run([{"data": [{"note": kept}]}, {"data": [{"note": new}]}])
        first, second = out[0]["data"][0]["note"], out[1]["data"][0]["note"]
        expect(first == kept, f"synthetic MAC {kept} was rewritten to {first}")
        expect(second not in (kept, new), f"a new MAC beside {kept} came out as {second}")

    # A serial that is not the row's MAC shares at most its last octet with it.
    row = run([{"data": [{"mac": "aa:bb:cc:dd:ee:01", "serialno": "112233445501"}]}])[0]["data"][0]
    expect(row["serialno"] != row["mac"].replace(":", ""),
           "a serial that differs from its row's MAC was replaced by that MAC")
    expect(row["serialno"] != "112233445501", "a serial was left as it was")
    # Control: a serial that IS the row's MAC stays in step with it.
    row = run([{"data": [{"mac": "aa:bb:cc:dd:ee:01", "serialno": "AABBCCDDEE01"}]}])[0]["data"][0]
    expect(row["serialno"] == row["mac"].replace(":", "").upper(),
           "a serial equal to its row's MAC no longer follows it")

    # An untouched capture: one access point, one client behind it, one event.
    ap, client = "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:77"
    reading = "Ch. 40 (5 GHz, 40 MHz), -60 dBm"
    capture = [
        {"data": [{"mac": ap, "model": "X1 Pro", "version": "9.9.9.1234", "sysid": 31337,
                   "name": "Kitchen AP", "ip": "10.20.30.40",
                   "stat": {"user-wifi0-abcdef0123456789abcdef01-tx_bytes": 7.0}}]},
        {"data": [{"mac": client, "oui": "Acme Corp", "dev_id": 4242, "dev_vendor": 0,
                   "ip": "10.20.30.41", "gw_ip": "192.168.1.1",
                   "last_uplink_mac": ap, "last_uplink_name": "Kitchen AP"}]},
        [{"parameters": {
            "DEVICE": {"id": ap, "model": "X1-Pro", "name": "Kitchen AP", "version": "9.9.9"},
            "CLIENT": {"id": client, "name": "Acme ee:77"},
            "CONSOLE_NAME": {"id": "Kitchen AP", "name": "Kitchen AP"},
            "CHANNEL": {"id": ap, "name": "40"},
            "WIFI_STATS": {"id": ap, "name": reading}}}],
    ]
    devices, clients, events = run(capture)
    device, sta, event = devices["data"][0], clients["data"][0], events[0]["parameters"]
    name = device["name"]
    expect(name == "device-1", f"a device name came out as {name!r}")
    expect([sta["last_uplink_name"], event["DEVICE"]["name"], event["CONSOLE_NAME"]["id"],
            event["CONSOLE_NAME"]["name"]] == [name] * 4,
           "a copy of a device's name did not become that device's synthetic name")
    expect(event["CHANNEL"]["name"] == "40" and event["WIFI_STATS"]["name"] == reading,
           "a reading stored under `name` in an event was rewritten")
    expect((device["model"], event["DEVICE"]["model"]) == ("model-1", "model-2"),
           "model labels are not `model-N` by first appearance")
    expect((device["version"], event["DEVICE"]["version"]) == ("version-1", "version-2"),
           "version labels are not `version-N` by first appearance")

    # A device class that names a product line, the same word in other text,
    # and an architecture. Controls: a role class, the word inside a longer
    # word, and `type` in an object that is not a device row.
    rows = run([{"data": [
        {"mac": ap, "model": "X1 Pro", "type": "zzq", "architecture": "riscv64",
         "paths": ["/sys/zzq/conf", "/sys/ZZQ/conf", "/sys/zzqx/conf"],
         "uplink": {"type": "wire"}},
        {"mac": client, "model": "X2", "type": "uap", "architecture": "riscv64"}]}])[0]["data"]
    expect((rows[0]["type"], rows[0]["architecture"]) == ("class-1", "arch-1"),
           "a product-line class or an architecture was left as it was")
    expect(rows[0]["paths"] == ["/sys/class-1/conf", "/sys/class-1/conf", "/sys/zzqx/conf"],
           "a class word in other text was not replaced, or part of a longer word was")
    expect((rows[1]["type"], rows[1]["architecture"], rows[0]["uplink"]["type"])
           == ("uap", "arch-1", "wire"),
           "a role class or an uplink type was rewritten, or one architecture got two labels")
    # A two-letter class is replaced under `type` and nowhere else: as a word
    # in other text it would match too much.
    short = run([{"data": [{"mac": ap, "model": "X1 Pro", "type": "zq", "note": "zq link"}]}])[0]["data"][0]
    expect((short["type"], short["note"]) == ("class-1", "zq link"),
           "a short class was left under `type`, or replaced as a word in other text")
    expect(sta["oui"] == "vendor-1", "a vendor name was not replaced")
    expect((device["sysid"], sta["dev_id"], sta["dev_vendor"]) == (1, 1, 0),
           "catalog numbers are not 1..n per key with zero left alone")
    expect((device["ip"], sta["ip"], sta["gw_ip"]) == ("192.168.1.10", "192.168.1.11", "192.168.1.1"),
           "private addresses are not renumbered from .10 with the gateway kept")
    expect(event["CLIENT"]["name"] == "client 00:77",
           "an auto-generated client name kept its vendor or its first octet")
    expect(list(device["stat"]) == ["user-wifi0-f00000000000000000000001-tx_bytes"]
           and list(device["stat"].values()) == [7.0],
           "an identifier inside a key's name was not rewritten, or its value moved")
    text = json.dumps([devices, clients, events])
    for real in ("Kitchen", "Acme", "X1", "9.9.9", "31337", "4242", "10.20.30.40",
                 "10.20.30.41", "abcdef01", ap, client):
        expect(real not in text, "a value of the made-up capture survived redaction")
    # A second run over its own output changes nothing.
    expect(run([devices, clients, events]) == [devices, clients, events],
           "a second run over redacted output changed it")

    # The same capture with the device row already redacted and the copies not:
    # the copies must take the row's name, not a new one that names no device.
    half = copy.deepcopy(capture)
    half[0]["data"][0]["name"] = "device-4"
    devices, clients, events = run(half)
    names = {devices["data"][0]["name"], clients["data"][0]["last_uplink_name"],
             events[0]["parameters"]["DEVICE"]["name"], events[0]["parameters"]["CONSOLE_NAME"]["name"]}
    expect(names == {"device-4"},
           "a copy of an already-redacted device's name got a name of its own")
    # A name beside the MAC of a device the corpus has no row for is still a
    # device's name. It gets a number above the one already in use, and an
    # empty vendor stays empty.
    half[1]["data"][0]["last_uplink_mac"] = "aa:bb:cc:dd:ee:99"
    half[1]["data"][0]["last_uplink_name"] = "Garage AP"
    half[1]["data"][0]["oui"] = ""
    stray = run(half)[1]["data"][0]
    expect(stray["last_uplink_name"] == "device-5",
           f"a name beside the MAC of an unlisted device came out as {stray['last_uplink_name']!r}")
    expect(stray["oui"] == "", "an empty vendor was filled in")

    # A device whose name is a number. Its own row is renamed; the text is not
    # chased through the corpus, where the same digits are a channel.
    out = run([{"data": [{"mac": ap, "model": "X1 Pro", "name": "40"}]},
               [{"parameters": {"CHANNEL": {"id": ap, "name": "40"}}}]])
    expect(out[0]["data"][0]["name"] == "device-1" and out[1][0]["parameters"]["CHANNEL"]["name"] == "40",
           "a device named like a number had its name replaced wherever the number appears")

    # A name is replaced where the structure says it is one, whatever it is
    # made of. A number as a name: under `last_uplink_name` beside a MAC, and
    # in an event's device block.
    out = run([{"data": [{"mac": ap, "model": "X1 Pro", "name": "40"}]},
               {"data": [{"mac": client, "oui": "", "last_uplink_mac": ap, "last_uplink_name": "40"},
                         {"mac": "aa:bb:cc:dd:ee:78", "oui": "", "last_uplink_mac": "aa:bb:cc:dd:ee:99",
                          "last_uplink_name": "555000111222"}]},
               [{"parameters": {"DEVICE": {"id": ap, "model": "X1-Pro", "name": "40"},
                                "CHANNEL": {"id": ap, "name": "40"}}}]])
    label = out[0]["data"][0]["name"]
    expect(label == "device-1"
           and out[1]["data"][0]["last_uplink_name"] == label
           and out[2][0]["parameters"]["DEVICE"]["name"] == label,
           "a device named with digits kept those digits where the structure marks its name")
    expect(out[1]["data"][1]["last_uplink_name"] == "device-2",
           "a name made of digits, beside the MAC of an unlisted device, survived")
    expect(out[2][0]["parameters"]["CHANNEL"]["name"] == "40",
           "a channel number under `name` was taken for a device's name")

    # A device whose own name looks auto-generated ("Vendor xx:yy") is one
    # device, with one name, in its row and in an event about it.
    out = run([{"data": [{"mac": client, "oui": "Acme Corp", "name": "Acme ee:77"}]},
               [{"parameters": {"CLIENT": {"id": client, "hostname": "laptop", "name": "Acme ee:77"}}}]])
    expect(out[1][0]["parameters"]["CLIENT"]["name"] == out[0]["data"][0]["name"] == "device-1",
           "one client is named differently in its row and in an event")
    # The same with a client whose name is made of digits: only the block's
    # shape (an `id` that is a MAC, beside a `hostname`) says it is a name.
    out = run([{"data": [{"mac": client, "oui": "Acme Corp", "name": "5550100"}]},
               [{"parameters": {"CLIENT": {"id": client, "hostname": "laptop", "name": "5550100"}}}]])
    expect(out[1][0]["parameters"]["CLIENT"]["name"] == out[0]["data"][0]["name"] == "device-1",
           "a client named with digits kept them in an event about it")
    # Control: an auto-generated name for a client that has no row keeps the
    # shape of one, without the vendor or the first octet.
    out = run([[{"parameters": {"CLIENT": {"id": client, "hostname": "laptop", "name": "Acme ee:77"}}}]])
    expect(out[0][0]["parameters"]["CLIENT"]["name"] == "client 00:77",
           "an auto-generated client name was not reduced to `client 00:yy`")

    # A device's name is not chased into values that are not names. A device
    # called "auto" must not turn a radio's `channel: "auto"` into a label.
    out = run([{"data": [{"mac": ap, "model": "X1 Pro", "name": "auto",
                          "radio_table": [{"name": "wifi0", "channel": "auto"}]}]},
               [{"parameters": {"CONSOLE_NAME": {"id": "auto", "name": "auto"}}}]])
    expect(out[0]["data"][0]["name"] == "device-1"
           and out[0]["data"][0]["radio_table"][0]["channel"] == "auto",
           "a device's name was replaced under a key that does not hold names")
    expect(out[1][0]["parameters"]["CONSOLE_NAME"] == {"id": "device-1", "name": "device-1"},
           "a device's name under `name` and `id` was not replaced")

    # Two differently named devices; a third place uses the first one's name
    # for the second one's MAC. Each device keeps its own label.
    out = run([{"data": [{"mac": ap, "model": "X1 Pro", "name": "North"},
                         {"mac": "aa:bb:cc:dd:ee:02", "model": "X1 Pro", "name": "South"}]},
               {"data": [{"mac": client, "oui": "", "last_uplink_mac": "aa:bb:cc:dd:ee:02",
                          "last_uplink_name": "North"}]}])
    north, south = out[0]["data"][0]["name"], out[0]["data"][1]["name"]
    expect(north != south and out[1]["data"][0]["last_uplink_name"] == south,
           "a stale copy of one device's name merged two devices, or named the wrong one")
    # ...and where no MAC says which device is meant, the text means the
    # device whose row carries it.
    out = run([{"data": [{"mac": ap, "model": "X1 Pro", "name": "North"},
                         {"mac": "aa:bb:cc:dd:ee:02", "model": "X1 Pro", "name": "South"}]},
               {"data": [{"mac": client, "oui": "", "last_uplink_mac": "aa:bb:cc:dd:ee:02",
                          "last_uplink_name": "North"}]},
               [{"parameters": {"CONSOLE_NAME": {"name": "North"}}}]])
    expect(out[2][0]["parameters"]["CONSOLE_NAME"]["name"] == out[0]["data"][0]["name"],
           "a device's name with no MAC beside it was read as another device's")

    # One old name left beside the MACs of two devices that now have different
    # names. Beside a MAC it means that device. Alone, it means neither.
    out = run([{"data": [{"mac": ap, "model": "X1 Pro", "name": "North"},
                         {"mac": "aa:bb:cc:dd:ee:02", "model": "X1 Pro", "name": "South"}]},
               {"data": [{"mac": client, "oui": "", "last_uplink_mac": ap, "last_uplink_name": "Old"},
                         {"mac": "aa:bb:cc:dd:ee:78", "oui": "", "last_uplink_mac": "aa:bb:cc:dd:ee:02",
                          "last_uplink_name": "Old"}]},
               [{"parameters": {"CONSOLE_NAME": {"name": "Old"}}}]])
    north, south = out[0]["data"][0]["name"], out[0]["data"][1]["name"]
    alone = out[2][0]["parameters"]["CONSOLE_NAME"]["name"]
    expect([row["last_uplink_name"] for row in out[1]["data"]] == [north, south],
           "an old name beside a device's MAC did not become that device's name")
    expect(re.fullmatch(r"device-\d+", alone) is not None and alone not in (north, south),
           "an old name shared by two devices was assigned to one of them")

    # Coordinates written as strings.
    out = run([{"server": {"lat": "37.7749", "lon": "-122.4194", "accuracy": "5"}}])[0]
    expect(out["server"] == {"lat": "<redacted>", "lon": "<redacted>", "accuracy": "<redacted>"},
           "a coordinate written as a string survived")

    # Every key that holds a controller-internal id, with a decimal and a hex value.
    for key in sorted(redactor.ID_KEYS):
        out = run([{"data": [{key: "12345"}, {key: "67c840ef2842943653b8e14f"}]}])[0]["data"]
        expect(all(re.fullmatch(r"0{12,}[0-9a-f]+", row[key]) and len(row[key]) == 24 for row in out)
               and out[0][key] != out[1][key],
               f"an id under `{key}` was not replaced by a 24-digit synthetic one")

    # Wide capability bit masks are per-model constants: searchable, and a
    # proxy for the firmware version. Small enumerations are kept.
    out = run([{"data": [{"fw_caps": -1234567890, "poe_caps": 48, "hw_caps": 0},
                         {"fw_caps": 987654321, "poe_caps": 16, "hw_caps": 0},
                         {"fw_caps": -1234567890, "poe_caps": 48},
                         {"fw_caps": 0}]}])[0]["data"]
    expect([row["fw_caps"] for row in out] == [1, 2, 1, 0],
           "wide capability masks are not 1..n per key with zero left alone")
    expect([row["poe_caps"] for row in out[:3]] == [48, 16, 48] and out[0]["hw_caps"] == 0,
           "a small capability value or a zero was rewritten")

    # A synthetic hex id and UUID already in the corpus, beside real ones.
    out = run([{"a": "f00000000000000000000001", "b": "00000000-0000-4000-8000-000000000001"},
               {"a": "abcdef0123456789abcdef01", "b": "3f2a9c1e-5b7d-4e8f-9a1b-2c3d4e5f6a7b"}])
    expect(out[1] == {"a": "f00000000000000000000002", "b": "00000000-0000-4000-8000-000000000002"},
           "a new hex id or UUID was given a value already in use")

    # Product names that sit under a plain `name`, and where an address was looked up.
    out = run([{"antenna_table": [{"name": "XYZ-Dual", "wifi0_gain": 3}],
                "server": {"provider": "Acme Net", "country": "Atlantis", "cc": "AT", "lat": 12.5,
                           "lon": -3.25},
                "geo": {"accuracy": 5.0, "country_code": "AT"}, "country_code": 840}])[0]
    expect(out["antenna_table"][0] == {"name": "model-1", "wifi0_gain": 3},
           "an antenna's product name was not replaced, or its gain was touched")
    expect(out["server"] == {"provider": "<redacted>", "country": "<redacted>", "cc": "<redacted>",
                             "lat": 0.0, "lon": 0.0},
           "a speed-test server's operator or location survived")
    expect(out["geo"] == {"accuracy": 0.0, "country_code": "<redacted>"} and out["country_code"] == 840,
           "the looked-up country survived, or the regulatory country number was touched")


def check_rules_can_fail(failures):
    """Give each corpus rule a value it must reject, and one clean document.

    A rule that never fires looks exactly like a corpus with nothing wrong.
    """
    clean = {"data": [{"mac": "02:00:00:00:01:aa", "oui": "vendor-1", "model": "model-1",
                       "version": "version-1", "dev_id": 1, "ip": "192.168.1.10",
                       "name": "device-1", "state": "ok"}]}
    # Exactly the kinds of text in `clean`: its values, then the names of its keys.
    exact = {"<mac>", "vendor-<n>", "model-<n>", "version-<n>", "<ip-four>", "device-<n>", "ok",
             "data", "mac", "oui", "model", "version", "dev_id", "ip", "name", "state"}
    # Names of the keys the cases below add. Their values are what is on trial.
    wider = exact | {"<redacted>", "<n>", "country_code", "country", "note", "last_uplink_name",
                     "last_uplink_mac", "hostname", "antenna_table", "lat", "provider",
                     "events", "parameters", "DEVICE", "id", "_id", "site_id", "fw_caps",
                     "type", "architecture", "uap", "class-<n>", "arch-<n>"}

    def found(document, vocabulary=wider, exact_vocabulary=False):
        return check_corpus({"made-up.json": document}, vocabulary, exact_vocabulary).failures

    if found(clean, exact, True):
        failures.append("guard self-test: a clean made-up document was rejected")
    row = lambda **changes: {"data": [{**clean["data"][0], **changes}]}
    cases = [
        ("vendor name is not synthetic", row(oui="Acme Corp")),
        ("model name is not synthetic", row(model="X1 Pro")),
        ("version string is not synthetic", row(version="9.9.9")),
        ("catalog number(s) under `dev_id`", row(dev_id=4242)),
        ("private host address(es) lie outside", row(ip="10.20.30.40")),
        ("country of the WAN address", row(country_code="US")),
        ("subscriber/geo field", row(country="Atlantis")),
        ("client name carries a vendor name", {"data": [clean["data"][0], {"name": "Acme 00:6a"}]}),
        ("a kind of text that is not in", row(note="Kitchen AP")),
        ("a kind of text that is not in", row(last_uplink_name="U9 Pro")),
        ("the name of a key: 24-digit hex identifier",
         row(**{"user-wifi0-abcdef0123456789abcdef01-tx_bytes": 1})),
        ("the name of a key: MAC outside", row(**{"aa:bb:cc:dd:ee:01-rx": 1})),
        ("the name of a key: a kind of text that is not in", row(**{"kitchen_ap_uptime": 1})),
        ("model name is not synthetic", row(antenna_table=[{"name": "XYZ-Dual"}])),
        ("geo coordinate or accuracy", row(lat=12.5)),
        ("subscriber/geo field", row(provider="Acme Net")),
        ("MAC outside the synthetic", row(mac="aa:bb:cc:dd:ee:01")),
        ("hostname", row(hostname="kitchen-laptop")),
        # Text of a kind that is listed, in a place that holds a name.
        ("device row name is not synthetic", row(name="ok")),
        ("copy of a device's name is not synthetic",
         row(last_uplink_mac="02:00:00:00:01:aa", last_uplink_name="555000111222")),
        ("copy of a device's name is not synthetic",
         {"data": [clean["data"][0]],
          "events": [{"parameters": {"DEVICE": {"id": "02:00:00:00:01:aa", "model": "model-1",
                                                "name": "40"}}}]}),
        ("controller-internal id is not synthetic", row(_id="12345")),
        ("controller-internal id is not synthetic", row(site_id="67c840ef2842943653b8e14f")),
        ("geo coordinate or accuracy", row(lat="37.7749")),
        ("wide capability bit mask", row(fw_caps=-1234567890)),
        ("device class names a product line", row(type="zzq")),
        ("hardware architecture is not synthetic", row(architecture="riscv64")),
        # Every value here is synthetic and listed, yet the redactor would
        # still change it: the copy names a device the row calls `device-1`.
        ("would still rewrite this file",
         row(last_uplink_mac="02:00:00:00:01:aa", last_uplink_name="device-7")),
    ]
    # A table keyed by a name, holding the same name: the key must not reach
    # the path of the failure its value raises.
    cases.append(("hostname is not synthetic", row(**{"study-printer": {"hostname": "study-printer"}})))

    def texts(node):
        """Every key and every leaf of a document, as text."""
        if isinstance(node, dict):
            return set(node) | set().union(*map(texts, node.values()))
        if isinstance(node, list):
            return set().union(*map(texts, node))
        return {json.dumps(node) if not isinstance(node, str) else node}

    for phrase, document in cases:
        reported = found(document)
        if not any(phrase in failure for failure in reported):
            failures.append(f"guard self-test: the rule that reports {phrase!r} did not fire")
        # A listed key may be spelled out; short numbers also occur in
        # indices and counts, so they prove nothing.
        planted = {t for t in texts(document) - texts(clean) - wider if len(t) >= 4}
        if any(text in failure for text in planted for failure in reported):
            failures.append(f"guard self-test: a message for {phrase!r} repeats what it rejects")
    allowed = [
        ("a channel number under `name` in an event", {"data": [clean["data"][0]], "events": [
            {"parameters": {"CHANNEL": {"id": "02:00:00:00:01:aa", "name": "40"}}}]}),
        ("a reduced auto-generated client name", {"data": [clean["data"][0]], "events": [
            {"parameters": {"CLIENT": {"id": "02:00:00:00:02:bb", "hostname": "client-1",
                                       "name": "client 00:bb"}}}]}),
        ("a small capability value", row(fw_caps=48)),
        ("a synthetic id", row(_id="000000000000000000000001")),
        ("a zeroed coordinate", row(lat=0.0)),
        ("a role class", row(type="uap")),
        ("a synthetic class and architecture", row(type="class-1", architecture="arch-1")),
    ]
    for what, document in allowed:
        extra = {"CHANNEL", "CLIENT", "client-<n>", "client 00:<octet>", "<hex>"}
        if found(document, wider | extra):
            failures.append(f"guard self-test: {what} was rejected")
    if not any("no longer occur" in failure for failure in found(clean, exact | {"Kitchen AP"}, True)):
        failures.append("guard self-test: a vocabulary wider than the corpus was accepted")


def check_fixed_point(parsed, failures):
    """Re-run the redactor in memory; any file it would change is unredacted."""
    redacted, _ = load_redactor().redact_corpus(parsed)
    for name in sorted(parsed):
        if redacted[name] != parsed[name]:
            failures.append(f"{name}: tools/redact-fixtures.py would still rewrite this file")


def check_tracked_sources(failures) -> str:
    """Flag MAC literals in tracked files whose prefix is not a known placeholder."""
    try:
        listed = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z"],
                                capture_output=True, check=True).stdout.decode()
    except (OSError, subprocess.CalledProcessError):
        return "source scan SKIPPED (not a git checkout) -- sources were NOT checked"
    names = [n for n in listed.split("\0")
             if n and n != "Cargo.lock" and not n.startswith("tests/fixtures/")]
    for name in names:
        try:
            text = (ROOT / name).read_text()
        except (OSError, UnicodeDecodeError):
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            for mac in MAC_RE.findall(line) + DASHED_MAC_RE.findall(line):
                if mac.lower().replace("-", ":")[:8] not in PLACEHOLDER_OUIS:
                    failures.append(f"{name}:{lineno}: MAC literal outside the placeholder prefixes")
    return f"{len(names)} tracked source files scanned for MAC literals"


def main() -> int:
    flags = {a for a in sys.argv[1:] if a.startswith("--")}
    positional = [a for a in sys.argv[1:] if not a.startswith("--")]
    if flags - {"--show-unvetted", "--write-vocabulary"} or len(positional) > 1:
        print(__doc__.strip().split("Run:", 1)[1], file=sys.stderr)
        return 2
    fixtures = Path(positional[0]) if positional else DEFAULT_FIXTURES
    files = sorted(fixtures.glob("*.json"))
    if not files:
        print(f"no fixtures found in {fixtures}", file=sys.stderr)
        return 2
    parsed = {p.name: json.loads(p.read_text()) for p in files}

    if "--write-vocabulary" in flags:
        kinds = audit_corpus(parsed, None).templates
        write_vocabulary(kinds)
        print(f"wrote {len(kinds)} kinds of text to {VOCABULARY.relative_to(ROOT)}; read the diff")
    vocabulary = load_vocabulary()
    # The vocabulary describes the committed corpus; another directory may
    # hold less than it lists.
    committed = fixtures.resolve() == DEFAULT_FIXTURES.resolve()
    audit = check_corpus(parsed, vocabulary if vocabulary is not None else set(), committed)
    failures = audit.failures
    if vocabulary is None:
        failures.append(f"{VOCABULARY.relative_to(ROOT)} is missing, so no text in the corpus is vetted")
    if "--show-unvetted" in flags:
        for kind, where in sorted(audit.templates.items()):
            if kind not in (vocabulary or set()):
                print(f"UNVETTED {json.dumps(kind)}   first at {where}")

    check_redactor_on_made_up_captures(failures)
    check_rules_can_fail(failures)
    source_note = check_tracked_sources(failures)

    # Fidelity: redaction must not have flattened the corpus into uniformity. If the
    # RF telemetry is gone, the fixtures pass every privacy check and test nothing.
    blob = "".join(p.read_text() for p in files)
    for field in ("cu_total", "cu_self_rx", "cu_self_tx", "tx_retries_pct",
                  "radio_table_stats", "satisfaction", "rssi", "channel"):
        if field not in blob:
            failures.append(f"fidelity: {field} missing from corpus")

    for f in failures[:25]:
        print(f"FAIL {f}")
    if len(failures) > 25:
        print(f"... and {len(failures) - 25} more")
    print(f"\n{source_note}")
    print(f"{len(files)} files, {len(audit.templates)} kinds of text, {len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

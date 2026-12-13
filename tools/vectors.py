#!/usr/bin/env python3
"""Generate wpa_core's own deterministic PSK test corpus.

Python 3 and cryptography >= 46. This tool uses only its inputs below.
All key material is public test data. Never use these values on a network.
"""
import argparse
import hashlib
import hmac
import struct
from pathlib import Path

from cryptography.hazmat.decrepit.ciphers.algorithms import ARC4
from cryptography.hazmat.primitives.ciphers import Cipher
from cryptography.hazmat.primitives.keywrap import aes_key_wrap

OUTPUT = Path(__file__).resolve().parents[1] / "tests/vectors.txt"


def sample(label, size=32):
    return hashlib.shake_256(b"wpa_core/test/v1/" + label.encode()).digest(size)


STA = bytes.fromhex("02ca11ab1e01")
AP = bytes.fromhex("06decafbad02")
ROAM_AP = bytes.fromhex("0a1234567890")
PMK = sample("master")
SNONCE = sample("station")
ANONCE = sample("access point")
ROAM_ANONCE = sample("second access point")
ROAM_RSNXE = bytes.fromhex("f4022100")
INITIAL_RSC = bytes.fromhex("5634120000000000")
ROTATED_RSC = bytes.fromhex("9876050403020000")
RSN = bytes.fromhex("000fac")
MIC_START = 81


def ptk(pmk, length, ap, snonce, anonce):
    # IEEE 802.11 J.7, PRF-384 or PRF-512.
    addresses = min(STA, ap) + max(STA, ap)
    nonces = min(snonce, anonce) + max(snonce, anonce)
    prefix = b"Pairwise key expansion\0" + addresses + nonces
    blocks = [hmac.digest(pmk, prefix + bytes([n]), "sha1") for n in range(4)]
    return b"".join(blocks)[:length]


def element(tag, payload):
    return bytes([tag, len(payload)]) + payload


def gtk_element(key, index):
    return element(221, RSN + bytes([1, index, 0]) + key)


class Suite:
    def __init__(self, name, *, legacy=False, tkip=False, pmk=PMK, ap=AP, attempt=0):
        self.name = name
        self.roam = ap == ROAM_AP
        self.legacy = legacy
        self.tkip = tkip
        self.width = 32 if tkip else 16
        # Match the test nonce callback across successive associations.
        self.snonce = bytes([SNONCE[0] ^ attempt]) + SNONCE[1:]
        self.anonce = ROAM_ANONCE if self.roam else ANONCE
        self.derived = ptk(pmk, 32 + self.width, ap, self.snonce, self.anonce)
        self.initial = sample(self.name + "/initial", self.width)
        self.rotation = sample(self.name + "/rotation", self.width)

    def ie(self, *, ap=False, transition=False):
        oui = bytes.fromhex("0050f2") if self.legacy else RSN
        cipher = oui + bytes([2 if self.tkip else 4])
        akms = [oui + b"\x02"]
        if transition:
            akms.append(oui + b"\x08")
        body = struct.pack("<H4sH4sH", 1, cipher, 1, cipher, len(akms)) + b"".join(akms)
        if self.legacy:
            return element(221, oui + b"\x01" + body + (b"\x0c\0" if ap else b""))
        caps = 0x84 if transition else (0x0c if ap else 0)
        return element(48, body + struct.pack("<H", caps))

    def wrap(self, data, iv):
        kek = self.derived[16:32]
        if self.tkip:
            encrypt = Cipher(ARC4(iv + kek), mode=None).encryptor()
            return encrypt.update(bytes(256) + data)[256:] + encrypt.finalize()
        return aes_key_wrap(kek, data + b"\xdd".ljust((-len(data)) % 8, b"\0")
                            if len(data) % 8 else data)

    def frame(self, bits, counter, length, *, nonce=bytes(32), data=b"", protect=False,
              rsc=bytes(8), version=2):
        iv = sample(f"{self.name}/iv/{counter}", 16) if self.tkip and protect else bytes(16)
        if protect:
            data = self.wrap(data, iv)
        info = bits | (1 if self.tkip else 2)
        header = struct.pack(">BBHBHHQ32s16s8s8x16xH", version, 3, 95 + len(data),
                             254 if self.legacy else 2, info, length, counter,
                             nonce, iv, rsc, len(data))
        packet = bytearray(header + data)
        if info & 0x100:
            digest = "md5" if self.tkip else "sha1"
            mic = hmac.digest(self.derived[:16], packet, digest)
            packet[MIC_START:MIC_START + 16] = mic[:16]
        return packet

    def m3(self, plaintext):
        return self.frame(0x1c8 if self.legacy else 0x13c8, 2, self.width,
                          nonce=self.anonce, data=plaintext, protect=not self.legacy,
                          rsc=INITIAL_RSC)

    def group(self, counter, index, key, *, rsc=ROTATED_RSC):
        bits = (0x380 | (index << 4)) if self.legacy else 0x1380
        data = key if self.legacy else gtk_element(key, index)
        return self.frame(bits, counter, self.width if self.legacy else 0,
                          data=data, protect=True, rsc=rsc)

    def exchange(self):
        length = self.width if self.legacy else 0
        # AP B advertises different optional capabilities with the same
        # negotiated mode. Its WPA2 M3 also authenticates its own RSNXE.
        rsn = self.ie(ap=not self.roam)
        extension = ROAM_RSNXE if self.roam and not self.legacy else b""
        data = rsn if self.legacy else rsn + extension + gtk_element(self.initial, 1)
        result = {
            "ie": rsn, "gtk": self.initial, "newgtk": self.rotation, "ptk": self.derived,
            "m1": self.frame(0x88, 1, self.width, nonce=self.anonce),
            "m2": self.frame(0x108, 1, length, nonce=self.snonce, data=self.ie()),
            "m3": self.m3(data),
            "m4": self.frame(0x108 if self.legacy else 0x308, 2, length),
            "rekey": self.group(4, 2, self.rotation),
            "rekey_reply": self.frame(0x320 if self.legacy else 0x300, 4, length),
        }
        if self.legacy:
            result.update(group=self.group(3, 1, self.initial, rsc=INITIAL_RSC),
                          group_reply=self.frame(0x310, 3, length))
            if self.tkip and not self.roam:
                # Group Michael failure immediately after the initial GTK.
                result["michael"] = self.frame(0x0f00, 4, 0, version=1)
        return result

    def variations(self):
        beacon = self.ie(ap=True)
        mixed = self.ie(ap=True, transition=True)
        extension = element(244, bytes([0x21, 0]))
        key = gtk_element(self.initial, 1)
        variants = {
            "rsn_mismatch": self.m3(self.ie() + key),
            "duplicate_gtk": self.m3(beacon + key * 2),
            "missing_gtk": self.m3(beacon),
            "bad_padding": self.m3(beacon + key + b"\xdd\x01"),
            "unknown_ie": self.m3(beacon + key + element(1, bytes([0x82]))),
            "mixed_ap_rsn": mixed, "rsnxe": extension,
            "mixed_m3": self.m3(mixed + extension + key),
            "missing_rsnxe": self.m3(mixed + key),
            "bad_rsnxe": self.m3(mixed + element(244, bytes([1, 0])) + key),
            "different_gtk": self.m3(beacon + gtk_element(self.rotation, 1)),
            "duplicate_ie": self.m3(beacon * 2 + key),
            "duplicate_xe": self.m3(mixed + extension * 2 + key),
            "same_initial": self.group(4, 1, self.initial),
            "alias": self.group(4, 2, self.initial),
            "same_slot": self.group(4, 1, self.rotation),
            "retry": self.group(5, 2, self.rotation),
            "third": self.group(6, 1, sample("third", self.width)),
            "retired": self.group(7, 1, self.initial),
            "index_zero": self.group(4, 0, self.rotation),
        }
        for i in range(16):
            variants[f"rotation{i}"] = self.group(4 + i, i % 4, bytes([i + 1]) * self.width)
        return variants


def generate():
    password_key = hashlib.pbkdf2_hmac("sha1", b"password", b"IEEE", 4096, 32)
    cases = {"pmk": PMK, "snonce": SNONCE, "initial_rsc": INITIAL_RSC, "rotated_rsc": ROTATED_RSC,
             "roam_ap": ROAM_AP, "roam_rsnxe": ROAM_RSNXE}

    def add(suite):
        values = suite.exchange()
        if suite.name == "ccmp":
            values.update(suite.variations())
        cases.update({f"{suite.name}_{key}": value for key, value in values.items()})

    for name, options in [
        ("ccmp", {}),
        ("wpa_ccmp", {"legacy": True}),
        ("rsn_tkip", {"tkip": True}),
        ("wpa_tkip", {"legacy": True, "tkip": True}),
        ("derived", {"pmk": password_key}),
    ]:
        add(Suite(name, **options))
        add(Suite(name + "_roam", ap=ROAM_AP, attempt=1, **options))
    # Return to AP A with its original ANonce but a fresh station nonce.
    add(Suite("derived_return", pmk=password_key, attempt=2))
    return "".join(f"{key} {val.hex()}\n" for key, val in sorted(cases.items()))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    content = generate()
    if args.write:
        OUTPUT.write_text(content)
    if OUTPUT.read_text() != content:
        raise ValueError("tests/vectors.txt is stale")
    print(f"{len(content.splitlines())} synthetic vectors verified")

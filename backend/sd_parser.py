"""
Binary NT security-descriptor parser
====================================
Parses self-relative Windows security descriptors (as returned in the LDAP
``nTSecurityDescriptor`` attribute) far enough to answer the questions the
AD CS checks ask: who owns the object and which SIDs hold which access rights.

Guarantee: :func:`parse_security_descriptor` NEVER raises. Malformed, truncated
or plainly wrong input returns whatever could be parsed so far (possibly an
empty descriptor). This mirrors how the rest of LURKHOUND treats collection
data - missing/unreadable means *unknown*, never a crash and never a finding.
"""
import struct
from typing import Any, Dict, List, Optional

# ACE types we understand
ACCESS_ALLOWED_ACE_TYPE = 0x00
ACCESS_DENIED_ACE_TYPE = 0x01
ACCESS_ALLOWED_OBJECT_ACE_TYPE = 0x05
ACCESS_DENIED_OBJECT_ACE_TYPE = 0x06

_ALLOW_TYPES = {ACCESS_ALLOWED_ACE_TYPE, ACCESS_ALLOWED_OBJECT_ACE_TYPE}
_DENY_TYPES = {ACCESS_DENIED_ACE_TYPE, ACCESS_DENIED_OBJECT_ACE_TYPE}
_OBJECT_TYPES = {ACCESS_ALLOWED_OBJECT_ACE_TYPE, ACCESS_DENIED_OBJECT_ACE_TYPE}

# Object-ACE flags
ACE_OBJECT_TYPE_PRESENT = 0x1
ACE_INHERITED_OBJECT_TYPE_PRESENT = 0x2

# Access-mask bits
GENERIC_ALL = 0x10000000
GENERIC_WRITE = 0x40000000
WRITE_DAC = 0x00040000
WRITE_OWNER = 0x00080000
ADS_RIGHT_DS_WRITE_PROP = 0x00000020
ADS_RIGHT_DS_CONTROL_ACCESS = 0x00000100
FULL_AD_RIGHTS = 0x000F01FF  # "all" mask seen on directory objects

# Control-access (extended right) GUIDs relevant to certificate enrollment
GUID_ENROLL = "0e10c968-78fb-11d2-90d4-00c04f79dc55"
GUID_AUTOENROLL = "a05b8cc2-17bc-4802-a710-e7c15ab866a2"


def _parse_sid(data: bytes, offset: int) -> Optional[str]:
    """Parse a binary SID at `offset`. Returns the string form or None."""
    try:
        if offset + 8 > len(data):
            return None
        revision = data[offset]
        sub_count = data[offset + 1]
        if revision != 1 or sub_count > 15:
            return None
        if offset + 8 + 4 * sub_count > len(data):
            return None
        authority = int.from_bytes(data[offset + 2:offset + 8], "big")
        subs = struct.unpack_from("<" + "I" * sub_count, data, offset + 8)
        return "S-1-" + str(authority) + "".join(f"-{s}" for s in subs)
    except (struct.error, IndexError, ValueError, TypeError):
        return None


def _sid_length(data: bytes, offset: int) -> int:
    try:
        return 8 + 4 * data[offset + 1]
    except (IndexError, TypeError):
        return 0


def _parse_guid(data: bytes, offset: int) -> Optional[str]:
    try:
        if offset + 16 > len(data):
            return None
        d1, d2, d3 = struct.unpack_from("<IHH", data, offset)
        d4 = data[offset + 8:offset + 16]
        return f"{d1:08x}-{d2:04x}-{d3:04x}-{d4[0]:02x}{d4[1]:02x}-" + "".join(f"{b:02x}" for b in d4[2:])
    except (struct.error, IndexError, ValueError, TypeError):
        return None


def _parse_dacl(data: bytes, offset: int) -> List[Dict[str, Any]]:
    aces: List[Dict[str, Any]] = []
    try:
        if offset + 8 > len(data):
            return aces
        ace_count = struct.unpack_from("<H", data, offset + 4)[0]
        pos = offset + 8
        for _ in range(ace_count):
            if pos + 4 > len(data):
                break
            ace_type = data[pos]
            ace_size = struct.unpack_from("<H", data, pos + 2)[0]
            if ace_size < 4 or pos + ace_size > len(data):
                break
            try:
                ace = _parse_ace(data, pos, ace_type)
                if ace is not None:
                    aces.append(ace)
            except (struct.error, IndexError, ValueError, TypeError):
                pass  # skip the broken ACE, keep walking
            pos += ace_size
    except (struct.error, IndexError, ValueError, TypeError):
        pass
    return aces


def _parse_ace(data: bytes, pos: int, ace_type: int) -> Optional[Dict[str, Any]]:
    if ace_type not in _ALLOW_TYPES and ace_type not in _DENY_TYPES:
        return None  # audit/compound/unknown ACE types are skipped
    mask = struct.unpack_from("<I", data, pos + 4)[0]
    object_type_guid = None
    inherited_object_type_guid = None
    sid_offset = pos + 8
    if ace_type in _OBJECT_TYPES:
        flags = struct.unpack_from("<I", data, pos + 8)[0]
        sid_offset = pos + 12
        if flags & ACE_OBJECT_TYPE_PRESENT:
            object_type_guid = _parse_guid(data, sid_offset)
            sid_offset += 16
        if flags & ACE_INHERITED_OBJECT_TYPE_PRESENT:
            inherited_object_type_guid = _parse_guid(data, sid_offset)
            sid_offset += 16
    sid = _parse_sid(data, sid_offset)
    if sid is None:
        return None
    return {
        "sid": sid,
        "mask": mask,
        "flags": data[pos + 1],          # ACE header flags: inheritance (0x08 = INHERIT_ONLY, 0x10 = INHERITED)
        "ace_type": "allow" if ace_type in _ALLOW_TYPES else "deny",
        "object_type_guid": object_type_guid,
        "inherited_object_type_guid": inherited_object_type_guid,
    }


def parse_security_descriptor(sd_bytes: Any) -> Dict[str, Any]:
    """Parse a self-relative security descriptor. Never raises."""
    result: Dict[str, Any] = {"owner_sid": None, "dacl": []}
    try:
        data = bytes(sd_bytes)
        if len(data) < 20:
            return result
        # Revision(1) Sbz1(1) Control(2) OffOwner(4) OffGroup(4) OffSacl(4) OffDacl(4)
        off_owner, _off_group, _off_sacl, off_dacl = struct.unpack_from("<IIII", data, 4)
        if 0 < off_owner < len(data):
            result["owner_sid"] = _parse_sid(data, off_owner)
        if 0 < off_dacl < len(data):
            result["dacl"] = _parse_dacl(data, off_dacl)
    except (struct.error, IndexError, ValueError, TypeError):
        pass  # return whatever was parsed so far
    return result


def mask_to_rights(mask: int, object_type_guid: Optional[str] = None) -> List[str]:
    """Translate an access mask (+ optional object-type GUID) into right names."""
    rights: List[str] = []
    try:
        mask = int(mask)
    except (TypeError, ValueError):
        return rights
    guid = (object_type_guid or "").lower() or None
    if mask & GENERIC_ALL or (mask & FULL_AD_RIGHTS) == FULL_AD_RIGHTS:
        rights.append("GenericAll")
    if mask & WRITE_DAC:
        rights.append("WriteDacl")
    if mask & WRITE_OWNER:
        rights.append("WriteOwner")
    # WriteProperty scoped to an extended-right GUID (Enroll / AutoEnroll) writes no attribute at all.
    # Windows' default certificate templates grant Domain Users exactly such an ACE (mask 0x130 on the
    # Enroll GUID) - it means "may enroll", not "may edit the template".
    if mask & GENERIC_WRITE or (mask & ADS_RIGHT_DS_WRITE_PROP and guid not in (GUID_ENROLL, GUID_AUTOENROLL)):
        rights.append("WriteProperty")
    if mask & ADS_RIGHT_DS_CONTROL_ACCESS:
        if guid == GUID_ENROLL:
            rights.append("Enroll")
        elif guid == GUID_AUTOENROLL:
            rights.append("AutoEnroll")
        elif guid is None:
            # Un-scoped control access applies to every extended right, enrollment included.
            rights.append("ControlAccess")
    return rights


def security_from_sd(sd_bytes: Any, sid_names: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """Convenience: parsed SD -> the {'owner','aces'} shape the AD CS checks consume."""
    parsed = parse_security_descriptor(sd_bytes)
    sid_names = sid_names or {}
    aces = []
    for ace in parsed["dacl"]:
        rights = mask_to_rights(ace["mask"], ace["object_type_guid"])
        if not rights:
            continue
        aces.append({
            "sid": ace["sid"],
            "principal": sid_names.get(ace["sid"], ace["sid"]),
            "rights": rights,
            "type": ace["ace_type"],
        })
    return {"owner": parsed["owner_sid"], "aces": aces}

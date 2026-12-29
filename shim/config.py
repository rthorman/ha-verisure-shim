"""Validate settings and construct site-specific access policies."""

import logging
import os
import re
import stat
import tomllib
from dataclasses import dataclass, field
from ipaddress import ip_address
from pathlib import Path

from .upstream import ARM_TARGETS

LOG = logging.getLogger("shim")
ALIAS = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9:_.-]{0,127}")
PRINTED_PLUG_LABEL = re.compile(r"[A-Za-z0-9]{4} [A-Za-z0-9]{4}")
TOKEN = re.compile(r"[A-Za-z0-9_-]{43,128}")


@dataclass(frozen=True)
class PlugPolicy:
    device_id: str
    allow_on: bool = False
    allow_off: bool = False


@dataclass(frozen=True)
class Config:
    host: str
    port: int
    certificate: Path
    private_key: Path
    installation: str
    username: str
    password: str = field(repr=False)
    arm_pin: str = field(repr=False)
    token: str = field(repr=False)
    arm_mode: str
    plugs: dict[str, PlugPolicy]
    allow_arm: bool = False
    arm_pin_from_request: bool = False
    telemetry: bool = False

    @classmethod
    def load(cls, path):
        return cls.from_settings(read_settings(path))

    @classmethod
    def from_settings(cls, settings):
        settings = settings.copy()
        expected = set(cls.__dataclass_fields__)
        settings.setdefault("allow_arm", False)
        settings.setdefault("arm_pin", "")
        settings.setdefault("arm_pin_from_request", False)
        settings.setdefault("telemetry", False)
        if set(settings) != expected:
            raise ValueError("configuration keys must match deploy/config.example.toml")
        flags = {"allow_arm", "arm_pin_from_request", "telemetry"}
        if any(type(settings[key]) is not bool for key in flags):
            raise ValueError("policy flags must be true or false")
        for key in expected - flags - {"plugs", "port", "arm_pin"}:
            if not isinstance(settings[key], str) or not settings[key].strip():
                raise ValueError(f"{key} must be a non-empty string")
        host = settings["host"]
        try:
            address = ip_address(host)
        except ValueError:
            address = None  # The HTTPS server can also bind to a host name.
        mapped = getattr(address, "ipv4_mapped", None)
        if host == "*" or address and (address.is_unspecified or mapped and mapped.is_unspecified):
            raise ValueError("host must bind to the intended service address, not a wildcard")
        if type(settings["port"]) is not int or not 1024 <= settings["port"] <= 65535:
            raise ValueError("port must be between 1024 and 65535")
        if settings["arm_mode"] not in ARM_TARGETS:
            raise ValueError("arm_mode must be home or away")
        if not IDENTIFIER.fullmatch(settings["installation"]):
            raise ValueError("installation must be the Verisure installation ID")
        if not isinstance(settings["arm_pin"], str):
            raise ValueError("arm_pin must be a quoted string")
        if settings["arm_pin_from_request"]:
            if not settings["allow_arm"] or settings["arm_pin"] != "":
                raise ValueError("request PIN mode requires arming permission and no stored PIN")
        elif (settings["allow_arm"] or settings["arm_pin"]) and not re.fullmatch(r"[0-9]{4,8}", settings["arm_pin"]):
            raise ValueError("arm_pin must be a quoted numeric PIN")
        if not TOKEN.fullmatch(settings["token"]):
            raise ValueError("generate a token with 'python -m shim token'")
        plugs = settings["plugs"]
        if not isinstance(plugs, dict) or any(not ALIAS.fullmatch(alias) for alias in plugs):
            raise ValueError("plugs must be a table with lowercase aliases")
        policies = {}
        legacy = False
        for alias, entry in plugs.items():
            if isinstance(entry, str):
                # Older configurations keep read access until explicit write grants are set.
                policy = PlugPolicy(entry)
                legacy = True
            elif (
                isinstance(entry, dict)
                and set(entry) == {"device_id", "allow_on", "allow_off"}
                and type(entry["allow_on"]) is bool
                and type(entry["allow_off"]) is bool
            ):
                policy = PlugPolicy(**entry)
            else:
                raise ValueError("plug entries require device_id, allow_on and allow_off")
            if not isinstance(policy.device_id, str) or not (
                IDENTIFIER.fullmatch(policy.device_id)
                or PRINTED_PLUG_LABEL.fullmatch(policy.device_id)
            ):
                raise ValueError("plug device_id must be a Verisure device ID")
            policies[alias] = policy
        if len({policy.device_id for policy in policies.values()}) != len(policies):
            raise ValueError("each Verisure plug ID must have a single alias")
        if legacy:
            LOG.warning("Legacy plug entries grant status only. Configure explicit write directions.")
        settings["plugs"] = policies
        for key in ("certificate", "private_key"):
            settings[key] = Path(settings[key])
            if not settings[key].is_absolute():
                raise ValueError(f"{key} must be an absolute path")
        return cls(**settings)


def read_settings(path):
    with path.open("rb") as file:
        metadata = os.fstat(file.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & 0o077:
            raise ValueError("configuration must be a private regular file (mode 0600 or 0400)")
        return tomllib.load(file)


def load_sites(path):
    settings = read_settings(path)
    if "sites" not in settings:
        return {None: Config.from_settings(settings)}

    sites = settings.pop("sites")
    common = {"host", "certificate", "private_key", "username", "password"}
    if set(settings) != common or not isinstance(sites, dict) or not sites:
        raise ValueError("multi-site configuration requires shared account settings and a sites table")

    result = {}
    for alias, site in sites.items():
        if not ALIAS.fullmatch(alias) or not isinstance(site, dict) or common & site.keys():
            raise ValueError("each site needs a lowercase alias and installation-specific settings")
        result[alias] = Config.from_settings(
            {**settings, "plugs": {}, **site}
        )
    for attribute in ("installation", "port", "token"):
        if len({getattr(site, attribute) for site in result.values()}) != len(result):
            raise ValueError(f"each site must have a unique {attribute}")
    return result

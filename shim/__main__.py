"""Run the shim and its local administration commands."""

import argparse
import asyncio
import json
import logging
import os
import secrets
import tomllib
from getpass import getpass
from pathlib import Path

from verisure import Error

from .account import VerisureAccount
from .cloud import CommandError
from .config import load_sites
from .operator import request_review
from .service import health, serve
from .state import DEFAULT_STATE, lock_state, site_directory
from .upstream import Verisure

LOG = logging.getLogger("shim")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["serve", "enroll", "inventory", "inventory-review",
                                            "inventory-approve", "token", "check-config", "health"])
    parser.add_argument("--revision", help="Reviewed inventory revision to acknowledge")
    parser.add_argument("--site", help="Site alias for multi-site inventory commands")
    parser.add_argument(
        "--config", type=Path, default=Path("/etc/verisure-shim/config.toml")
    )
    parser.add_argument("--state-dir", type=Path, default=DEFAULT_STATE)
    args = parser.parse_args()
    if args.command == "token":
        print(secrets.token_urlsafe(32))
        return 0
    os.umask(0o077)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        # Legacy local review clients selected the socket using --state-dir.
        # With --site, verify the alias against the selected configuration.
        if args.command in ("inventory-review", "inventory-approve"):
            if args.command == "inventory-approve" and not args.revision:
                raise ValueError("inventory-approve requires --revision from inventory-review")
            if args.site is not None and args.site not in load_sites(args.config):
                raise ValueError("unknown site alias")
            state = site_directory(args.state_dir, args.site)
            result = asyncio.run(request_review(state, args.revision))
            print(json.dumps(result, indent=2))
            return 0 if result.get("ok") else 1

        configs = load_sites(args.config)
        first = next(iter(configs.values()))
        if args.command == "health":
            health(configs)
            return 0
        if args.command == "check-config":
            account = VerisureAccount(first, args.state_dir / "session.json")
            account._load_session()
            print("Configuration and account-bound session are valid")
            return 0
        if args.command == "inventory" and args.site not in configs:
            raise ValueError("choose a configured site with --site")
        with lock_state(args.state_dir) as cookie:
            account = VerisureAccount(first, cookie)
            if args.command == "serve":
                asyncio.run(serve(configs, account, args.state_dir))
            else:
                if args.command == "enroll":
                    result = account.enroll(
                        lambda: getpass("Verisure verification code: ")
                    )
                else:
                    backend = Verisure(configs[args.site], account=account)
                    result = backend.run(backend.inventory)
                print(json.dumps(result, indent=2))
    except CommandError as error:
        LOG.error("%s", error.code)
        return 1
    except Error as error:
        LOG.error("Verisure enrollment failed (%s)", type(error).__name__)
        return 1
    except (OSError, ValueError) as error:
        # TOML parser errors can contain fragments of a private configuration.
        if isinstance(error, tomllib.TOMLDecodeError):
            LOG.error("Invalid TOML configuration")
        else:
            LOG.error("%s", error)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

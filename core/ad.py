# Active Directory: only asks AD "is this password right, and is this person allowed in?"
# Knows nothing about vaults or GrishaKey accounts. The vault key is never sent to AD.
# LDAPS only (port 636) with the certificate checked against our CA. Never plain LDAP.
import ssl
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from ldap3 import BASE, SUBTREE, Connection, Server, Tls
from ldap3.core.exceptions import LDAPBindError, LDAPException
from ldap3.utils.conv import escape_bytes, escape_filter_chars

# userAccountControl bit set when the account is disabled in AD
ACCOUNT_DISABLE = 0x2
# "member of this group, directly or through nested groups" (LDAP_MATCHING_RULE_IN_CHAIN)
IN_CHAIN = "1.2.840.113556.1.4.1941"


@dataclass
class ADConfig:
    server: str                 # the domain controller's host name, e.g. dc01.example.local
    base_dn: str                # where to search for users, e.g. DC=example,DC=local
    bind_user: str              # read-only service account, used only to search
    bind_password: str = field(repr=False)
    ca_cert: str = ""           # the CA certificate that signed the DC's LDAPS certificate
    required_group: str | None = None   # only members of this group (nested groups count) may sign in; None = no group check
    # Only users inside these OUs (sub-OUs included) may sign in; empty = anyone under base_dn
    user_ous: list[str] = field(default_factory=list)


NO_SCOPE_MESSAGE = "Set AD_USER_OU, AD_REQUIRED_GROUP, or both, so not everyone in the domain can sign in."


def parse_user_ous(text: str | None) -> list[str]:
    # AD_USER_OU: full OU addresses separated by semicolons (the addresses themselves contain commas)
    return [part.strip() for part in (text or "").split(";") if part.strip()]


def config_from_settings(settings: dict[str, str]) -> ADConfig:
    # Builds the ADConfig from the AD_* settings (main.py passes them in; core/ never reads the environment).
    # Raises ValueError with a clear message if something required is missing.
    values = {name: (settings.get(name) or "").strip() for name in (
        "AD_SERVER", "AD_BASE_DN", "AD_BIND_USER", "AD_BIND_PASSWORD", "AD_CA_CERT", "AD_REQUIRED_GROUP")}
    missing = [name for name in ("AD_SERVER", "AD_BASE_DN", "AD_BIND_USER", "AD_BIND_PASSWORD", "AD_CA_CERT")
               if not values[name]]
    if missing:
        raise ValueError("AD_ENABLED=true, but these settings are missing: " + ", ".join(missing))
    user_ous = parse_user_ous(settings.get("AD_USER_OU"))
    # At least one of them, so not everyone in the domain can sign in
    if not user_ous and not values["AD_REQUIRED_GROUP"]:
        raise ValueError(NO_SCOPE_MESSAGE)
    if not Path(values["AD_CA_CERT"]).is_file():
        raise ValueError(f"AD_CA_CERT file not found: {values['AD_CA_CERT']}\n"
                         "It must be the CA certificate that signed the domain controller's LDAPS certificate.")
    return ADConfig(
        server=values["AD_SERVER"],
        base_dn=values["AD_BASE_DN"],
        bind_user=values["AD_BIND_USER"],
        bind_password=values["AD_BIND_PASSWORD"],
        ca_cert=values["AD_CA_CERT"],
        required_group=values["AD_REQUIRED_GROUP"] or None,
        user_ous=user_ous,
    )


@dataclass
class ADUser:
    guid: str            # objectGUID as a hex string: links the account even if names change
    dn: str
    username: str        # sAMAccountName
    email: str           # mail, or userPrincipalName when mail is empty
    display_name: str


class ADError(Exception):
    # AD unreachable or the service account fails (not the user's fault)
    pass


def _server(config: ADConfig) -> Server:
    # LDAPS with the DC's certificate checked against our CA. Never CERT_NONE.
    tls = Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=config.ca_cert)
    return Server(config.server, port=636, use_ssl=True, tls=tls, connect_timeout=5)


def _in_group(connection: Connection, config: ADConfig, user_dn: str) -> bool:
    # Is the user in the required group, directly or through nested groups?
    # Searches the user's own entry, so the DN never goes into a filter.
    group = escape_filter_chars(config.required_group)
    connection.search(user_dn, f"(memberOf:{IN_CHAIN}:={group})", BASE, attributes=[])
    return any(item.get("type") == "searchResEntry" for item in connection.response or [])


def _find_one(connection: Connection, config: ADConfig, search_filter: str) -> dict | None:
    # Searches each allowed OU in order (or base_dn when no OUs are set), SUBTREE, so sub-OUs count.
    # AD decides what's inside an OU; DNs are never compared by hand. The first OU with exactly one
    # match wins; nothing (or more than one) everywhere → None.
    for search_base in config.user_ous or [config.base_dn]:
        connection.search(search_base, search_filter, SUBTREE,
                          attributes=["objectGUID", "sAMAccountName", "userPrincipalName", "mail",
                                      "displayName", "userAccountControl"])
        entries = _entries(connection)
        if len(entries) == 1:
            return entries[0]
    return None


def _entries(connection: Connection) -> list[dict]:
    # Real search results only (AD also returns referrals)
    return [item for item in connection.response or [] if item.get("type") == "searchResEntry"]


def _first(attributes: dict, name: str) -> str:
    value = attributes.get(name)
    if isinstance(value, list):
        value = value[0] if value else ""
    return "" if value is None else str(value)


def _ad_user(entry: dict) -> ADUser | None:
    # The ADUser for one search result (None if it has no objectGUID)
    attributes = entry.get("attributes", {})
    raw_guid = (entry.get("raw_attributes", {}).get("objectGUID") or [b""])[0]
    guid = raw_guid.hex() if isinstance(raw_guid, bytes) else str(raw_guid).strip("{}").replace("-", "")
    if not guid:
        return None
    username = _first(attributes, "sAMAccountName")
    email = _first(attributes, "mail") or _first(attributes, "userPrincipalName")
    return ADUser(guid=guid, dn=entry["dn"], username=username, email=email.lower(),
                  display_name=_first(attributes, "displayName") or username)


def authenticate(config: ADConfig, login: str, password: str, server: Server | None = None, *,
                 client_strategy=None,
                 group_check: Callable[[Connection, ADConfig, str], bool] | None = None) -> ADUser | None:
    # The ADUser if AD accepts this login and password and the person is allowed in, otherwise None.
    # Raises ADError if AD can't be reached or the service account can't sign in.
    # server, client_strategy, and group_check let tests use ldap3's fake server
    # (it can't evaluate the nested-group rule, so tests pass a simpler group check).
    login = (login or "").strip()

    # 1. Never bind with an empty password: that's an anonymous bind and can report success
    if not login or not password:
        return None

    server = server or _server(config)
    strategy = {"client_strategy": client_strategy} if client_strategy else {}
    group_check = group_check or _in_group

    service = None
    user_connection = None
    try:
        # 2–3. Bind as the read-only service account
        try:
            service = Connection(server, user=config.bind_user, password=config.bind_password,
                                 raise_exceptions=False, **strategy)
            if not service.bind():
                raise ADError("The service account couldn't sign in to the domain.")
        except LDAPException as e:
            raise ADError("Can't reach the domain.") from e

        # 4. Find exactly one user by sAMAccountName, userPrincipalName, or email (every value escaped)
        x = escape_filter_chars(login)
        search_filter = f"(&(objectClass=user)(|(sAMAccountName={x})(userPrincipalName={x})(mail={x})))"
        try:
            entry = _find_one(service, config, search_filter)
        except LDAPException as e:
            raise ADError("The domain search failed.") from e
        if entry is None:
            return None
        attributes = entry.get("attributes", {})
        user_dn = entry["dn"]

        # 5. Disabled in AD (checked before the password, so it never adds to AD's lockout count)
        try:
            account_control = int(_first(attributes, "userAccountControl") or 0)
        except ValueError:
            account_control = 0
        if account_control & ACCOUNT_DISABLE:
            return None

        # 6. Not in the required group (also before the password). No group set → skipped.
        try:
            if config.required_group and not group_check(service, config, user_dn):
                return None
        except LDAPException as e:
            raise ADError("The domain group check failed.") from e

        # 7. Bind as the user with the typed password
        try:
            user_connection = Connection(server, user=user_dn, password=password,
                                         raise_exceptions=False, **strategy)
            if not user_connection.bind():
                return None
        except LDAPBindError:
            return None
        except LDAPException as e:
            raise ADError("Can't reach the domain.") from e

        return _ad_user(entry)
    finally:
        # 8. Always unbind both connections
        for connection in (user_connection, service):
            if connection is not None:
                try:
                    connection.unbind()
                except Exception:
                    pass


def check_account(config: ADConfig, guid: str, server: Server | None = None, *,
                  client_strategy=None,
                  group_check: Callable[[Connection, ADConfig, str], bool] | None = None) -> ADUser | None:
    # Is the AD user with this objectGUID still enabled and in the required group?
    # Uses only the service account (no user password), so a remembered domain sign-in can be
    # re-checked every time the vault is unlocked. ADUser if yes, None if not.
    # Raises ADError if AD can't be reached or the service account can't sign in.
    try:
        guid_bytes = bytes.fromhex(guid)
    except (TypeError, ValueError):
        return None
    if not guid_bytes:
        return None

    server = server or _server(config)
    strategy = {"client_strategy": client_strategy} if client_strategy else {}
    group_check = group_check or _in_group

    service = None
    try:
        try:
            service = Connection(server, user=config.bind_user, password=config.bind_password,
                                 raise_exceptions=False, **strategy)
            if not service.bind():
                raise ADError("The service account couldn't sign in to the domain.")
            # The GUID is escaped byte by byte, so nothing from it can change the filter.
            # Same OUs as sign-in, so moving someone out of the OU ends a remembered sign-in too.
            entry = _find_one(service, config, f"(&(objectClass=user)(objectGUID={escape_bytes(guid_bytes)}))")
        except LDAPException as e:
            raise ADError("Can't reach the domain.") from e

        if entry is None:
            return None
        try:
            account_control = int(_first(entry.get("attributes", {}), "userAccountControl") or 0)
        except ValueError:
            account_control = 0
        if account_control & ACCOUNT_DISABLE:
            return None
        try:
            if config.required_group and not group_check(service, config, entry["dn"]):
                return None
        except LDAPException as e:
            raise ADError("The domain group check failed.") from e
        return _ad_user(entry)
    finally:
        if service is not None:
            try:
                service.unbind()
            except Exception:
                pass

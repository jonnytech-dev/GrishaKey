import sqlite3
import time
from core import ad, crypto, storage
import uuid
import string
from dataclasses import dataclass, field
from core.models import ADProof, Session
import os
from datetime import datetime, timezone
from core.config import env_int
from cryptography.exceptions import InvalidTag

def _env_int(name: str, default: int, minimum: int = 1, maximum: int = 100) -> int:
    # A whole number from .env, kept within safe limits.
    # Bad or missing values fall back to the default instead of crashing or disabling the lockout.
    try:
        value = int(os.environ.get(name, default))
    except ValueError:
        return default
    return max(minimum, min(value, maximum))

# Password and passphrase limits (from .env, kept in safe ranges)
MAX_FAILED_LOGIN_ATTEMPTS = env_int("MAX_FAILED_LOGIN_ATTEMPTS", 10, minimum=5, maximum=60)
MAX_FAILED_REGISTER_ATTEMPTS = env_int("MAX_FAILED_REGISTER_ATTEMPTS", 5, minimum=5, maximum=60)

# ---------- Custom error exceptions ----------
# Username or email is already taken
class UserExistsError(Exception):
    pass

# Password is less than 12 or more than 256 characters long
class PasswordComplexityError(ValueError):
    pass

# Wrong email or password when attempting to login
class InvalidCredentialsError(Exception):
    pass

# Too many login attempts error
class AccountLockedError(Exception):
    pass

# Right password, but an admin disabled the account
class AccountDisabledError(Exception):
    pass

# An admin turned sign-ups off
class RegistrationClosedError(Exception):
    pass

DISABLED_MESSAGE = "This account is disabled. Contact your administrator."
REGISTRATION_CLOSED_MESSAGE = "Sign-ups are closed. Ask an administrator for an account."

# ---------- Active Directory errors ----------
# AD accepted the domain password, but there's no GrishaKey account for this domain user yet.
# The caller asks for a master password and calls ad_create_account with .proof (never the password).
class ADSetupRequired(Exception):
    def __init__(self, proof: ADProof | None = None):
        super().__init__("Set up your vault")
        self.proof = proof

# The domain step (step 1) is too old, or AD no longer allows this person in: sign in to AD again
class ADProofExpired(Exception):
    pass

# How long the website's step 1 stays valid while the "Unlock your vault" page is open
AD_WEB_PROOF_SECONDS = 5 * 60

AD_EMAIL_TAKEN_MESSAGE = "An account with this email already exists. Ask an administrator."
AD_USERNAME_TAKEN_MESSAGE = "An account with this username already exists. Ask an administrator."
AD_ALREADY_SET_UP_MESSAGE = "Your vault is already set up. Sign in instead."
AD_SAME_PASSWORD_MESSAGE = "Your master password must be different from your domain password."
AD_PROFILE_MANAGED_MESSAGE = "Your username and email come from your domain."


def _now() -> str:
    # UTC time in the same format SQLite uses, e.g. "2026-11-16 14:03:22"
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _user_id_for_email(db_connection: sqlite3.Connection, email: str) -> str | None:
    # For audit entries only: which account an email belongs to (None if no account)
    user = storage.get_user_by_email(db_connection, email)
    return None if user is None else user["user_id"]


def is_registration_open(db_connection: sqlite3.Connection) -> bool:
    # Sign-ups are open unless an admin turned them off.
    # With no accounts at all they're always open, so a new install can create its first admin.
    if storage.count_users(db_connection) == 0:
        return True
    return storage.get_setting(db_connection, "registration_open", "true") != "false"


# ---------- Register & Login ----------

# Password requirement characters
strong_characters = string.digits + string.punctuation

# Register a new user
# Registration attempts do not get logged for password failures
def register(db_connection: sqlite3.Connection, username: str, email: str, password: str,
             ip_address: str | None = None) -> str:
    # An admin can close sign-ups (never on an empty install, so the first admin can register)
    if not is_registration_open(db_connection):
        raise RegistrationClosedError(REGISTRATION_CLOSED_MESSAGE)

    # Check if user is blocked from making too many requests
    if storage.count_recent_registers_by_ip_address(db_connection, ip_address, 15) >= MAX_FAILED_REGISTER_ATTEMPTS:
        raise AccountLockedError("Too many register attempts")

    # Verify password is strong/secure
    if len(password) < 12:
        raise PasswordComplexityError("Password must be at least 12 characters")
    elif len(password) > 256:
        raise PasswordComplexityError("Password must not be more than 256 characters")

    # Record the attempt BEFORE the transaction, so it counts even if registering fails
    # (record_register_attempt commits on its own, so it can't go inside the with block)
    storage.record_register_attempt(db_connection, ip_address)

    user_id, role = _create_account(db_connection, username, email, password)

    storage.add_audit(db_connection, "register", actor_user_id=user_id, target_user_id=user_id,
                      ip=ip_address, detail="first account, made admin" if role == "admin" else None)
    return user_id


def _create_account(db_connection: sqlite3.Connection, username: str, email: str, password: str,
                    ad_guid: str | None = None) -> tuple[str, str]:
    # The key setup every account gets (local and AD): password hash, DEK, key pair, Personal vault.
    # ad_guid set → the account is an AD account linked to that AD user.
    # Returns (user_id, role). Taken username or email → UserExistsError.

    # Login: password hash
    user_id = str(uuid.uuid4())
    password_hash = crypto.hash_password(password)

    # Password → KEK → locks the DEK
    kek_salt = crypto.new_salt()
    kek = crypto.derive_kek(password, kek_salt)
    dek = crypto.new_dek()
    encrypted_dek_nonce, encrypted_dek = crypto.encrypt(kek, dek, crypto.user_dek_aad(user_id))

    # Key pair: DEK locks the private key, public key is stored plain
    private_key, public_key = crypto.new_key_pair()
    private_key_nonce, encrypted_private_key = crypto.encrypt(dek, private_key, crypto.user_private_key_aad(user_id))

    # Personal vault: new vault key, encrypted name, wrapped for the new user
    vault_id = str(uuid.uuid4())
    vault_key = crypto.new_vault_key()
    vault_name_nonce, encrypted_vault_name = crypto.encrypt(vault_key, "Personal".encode(), crypto.vault_name_aad(vault_id))
    wrapped_vault_key = crypto.wrap_for_public_key(public_key, vault_key, crypto.wrapped_vault_key_aad(vault_id, user_id))

    # Save the user, their vault, and their vault share together, or none of them
    try:
        with db_connection:
            # The first account on an install (no admin yet) becomes the admin
            role = "admin" if storage.count_admins(db_connection, include_disabled=True) == 0 else "user"
            storage.create_user(
                db_connection,
                user_id=user_id,
                username=username,
                email=email,
                password_hash=password_hash,
                encrypted_dek=encrypted_dek,
                encrypted_dek_nonce=encrypted_dek_nonce,
                kek_salt=kek_salt,
                public_key=public_key,
                encrypted_private_key=encrypted_private_key,
                private_key_nonce=private_key_nonce,
                role=role,
            )
            storage.create_vault(
                db_connection,
                vault_id=vault_id,
                encrypted_vault_name=encrypted_vault_name,
                vault_name_nonce=vault_name_nonce,
                owner_id=user_id,
            )
            storage.create_vault_share(
                db_connection,
                vault_id=vault_id,
                user_id=user_id,
                wrapped_vault_key=wrapped_vault_key,
            )
            if ad_guid is not None:
                storage.link_ad_account(db_connection, user_id, ad_guid)
    except sqlite3.IntegrityError as e:
        raise UserExistsError("Username or Email already exists") from e

    return user_id, role

# A real Argon2 hash of a throwaway value, used to keep timing the same for unknown emails

# A real Argon2 hash of a throwaway value, used to keep timing the same for unknown emails
_DUMMY_HASH = crypto.hash_password("dummy-password-for-timing")

def login(db_connection: sqlite3.Connection, email: str, password: str, ip_address: str | None = None,
          via: str = "web") -> Session:
    # via is "web" or "extension", only used to label the audit entry
    # Check if user is blocked from making too many request
    if storage.count_recent_logins_by_ip_address(db_connection, ip_address, 15) >= MAX_FAILED_LOGIN_ATTEMPTS or storage.count_recent_logins_by_email(db_connection, email, 15) >= MAX_FAILED_LOGIN_ATTEMPTS:
        storage.add_audit(db_connection, "login_locked", target_user_id=_user_id_for_email(db_connection, email),
                          ip=ip_address, detail=f"via {via}")
        raise AccountLockedError("Too many login attempts")

    # Find user by email
    user = storage.get_user_by_email(db_connection, email)

    # AD accounts always sign in through AD (ad_login), never here: treated like an unknown email
    if user is not None:
        account = storage.get_user_account(db_connection, user["user_id"])
        if account is not None and account["auth_source"] == "ad":
            user = None

    # If user does not exist, hash the dummy password to prevent attackers from using time measuring
    if user is None:
        # Check if password provided matches the password hash stored
        crypto.verify_password(_DUMMY_HASH, password)
        # Record register attempt
        storage.record_login_attempt(db_connection, ip_address, email, 0)
        storage.add_audit(db_connection, "login_failed", ip=ip_address, detail=f"via {via}")
        raise InvalidCredentialsError("Incorrect email or password")

    if crypto.verify_password(user["password_hash"], password) == False:
        storage.record_login_attempt(db_connection, ip_address, email, 0)
        storage.add_audit(db_connection, "login_failed", target_user_id=user["user_id"],
                          ip=ip_address, detail=f"via {via}")
        raise InvalidCredentialsError("Incorrect email or password")

    # Only checked AFTER the password, so this message never reveals whether an email has an account.
    # Counted as a failed attempt, so the lockout still applies.
    account = storage.get_user_account(db_connection, user["user_id"])
    if account is not None and account["disabled_at"] is not None:
        storage.record_login_attempt(db_connection, ip_address, email, 0)
        storage.add_audit(db_connection, "login_disabled", target_user_id=user["user_id"],
                          ip=ip_address, detail=f"via {via}")
        raise AccountDisabledError(DISABLED_MESSAGE)

    session = _open_session(user, password)

    # Record login attempt as successful
    storage.record_login_attempt(db_connection, ip_address, email, 1)
    storage.set_last_login(db_connection, user["user_id"], _now())
    storage.add_audit(db_connection, "login_success", actor_user_id=user["user_id"],
                      target_user_id=user["user_id"], ip=ip_address, detail=f"via {via}")

    # Return the session data to the caller (server code)
    # DEK stays in server memory, never stored in the DB or remembered after logout
    return session


def _open_session(user: sqlite3.Row, password: str) -> Session:
    # Unlocks the vault keys with the master password. Used by the local sign-in and ad_login.
    # Derive the KEK by the provided password and the stored salt
    kek = crypto.derive_kek(password, user['kek_salt'])

    # AAD / Labels
    dek_aad = crypto.user_dek_aad(user['user_id'])
    private_key_aad = crypto.user_private_key_aad(user['user_id'])

    # Decrypt the encrypted DEK to get the plain DEK
    dek = crypto.decrypt(kek, user["encrypted_dek_nonce"], user["encrypted_dek"], dek_aad)
    private_key = crypto.decrypt(dek, user["private_key_nonce"], user["encrypted_private_key"], private_key_aad)

    return Session(user["user_id"], user["role"], private_key, user["private_key_nonce"], user["public_key"])


# ---------- Active Directory sign-in ----------
# The domain password only answers "is this person allowed in?". The master password unlocks the
# vault exactly like a local account. The domain password never derives, wraps, or unlocks any key,
# and is never logged or stored.

def _ad_detail(via: str) -> str:
    # Audit label: "via AD" on the website, "via AD (extension)" from the extension
    return "via AD" if via == "web" else f"via AD ({via})"


def _ad_locked(db_connection: sqlite3.Connection, login_value: str, ip_address: str | None) -> bool:
    # Same lockout as the local sign-in: by IP and by the login value typed
    return (storage.count_recent_logins_by_ip_address(db_connection, ip_address, 15) >= MAX_FAILED_LOGIN_ATTEMPTS
            or storage.count_recent_logins_by_email(db_connection, login_value, 15) >= MAX_FAILED_LOGIN_ATTEMPTS)


def _ad_check(db_connection: sqlite3.Connection, login_value: str, domain_password: str,
              ip_address: str | None, ad_config: ad.ADConfig, detail: str) -> ad.ADUser:
    # Asks AD. ADError (domain unreachable) is raised as-is and doesn't count as a failed attempt.
    # AD says no (wrong password, disabled in AD, not in the group, unknown) → failed attempt, vague error.
    try:
        ad_user = ad.authenticate(ad_config, login_value, domain_password)
    except ad.ADError:
        storage.add_audit(db_connection, "ad_unreachable", ip=ip_address, detail=detail)
        raise
    if ad_user is None:
        storage.record_login_attempt(db_connection, ip_address, login_value, 0)
        storage.add_audit(db_connection, "login_failed", ip=ip_address, detail=detail)
        raise InvalidCredentialsError("Incorrect username or password")
    return ad_user


def _sync_ad_profile(db_connection: sqlite3.Connection, user_id: str, ad_user: ad.ADUser) -> None:
    # Username and email come from AD. Skipped if they'd clash with another account.
    try:
        with db_connection:
            storage.update_ad_profile(db_connection, user_id, ad_user.username, ad_user.email)
    except sqlite3.IntegrityError:
        pass


def _refuse_disabled(db_connection: sqlite3.Connection, user: sqlite3.Row, login_value: str,
                     ip_address: str | None, detail: str) -> None:
    # Disabled in GrishaKey (AD already confirmed who they are). Counted as a failed attempt.
    if user["disabled_at"] is not None:
        storage.record_login_attempt(db_connection, ip_address, login_value, 0)
        storage.add_audit(db_connection, "login_disabled", target_user_id=user["user_id"],
                          ip=ip_address, detail=detail)
        raise AccountDisabledError(DISABLED_MESSAGE)


def ad_verify(db_connection: sqlite3.Connection, login: str, domain_password: str, ip_address: str | None,
              ad_config: ad.ADConfig, via: str = "web") -> ADProof:
    # Step 1 of a domain sign-in: AD checks the domain password. Returns an ADProof (never the password).
    # No account yet → ADSetupRequired (the caller asks for a master password).
    login_value = (login or "").strip()
    detail = _ad_detail(via)

    # 1. Lockout first, exactly like the local sign-in
    if _ad_locked(db_connection, login_value, ip_address):
        storage.add_audit(db_connection, "login_locked", ip=ip_address, detail=detail)
        raise AccountLockedError("Too many login attempts")

    # 2. Is this domain user allowed in?
    ad_user = _ad_check(db_connection, login_value, domain_password, ip_address, ad_config, detail)

    # 3. Linked by objectGUID, so renames in AD don't matter
    user = storage.get_user_by_ad_guid(db_connection, ad_user.guid)
    if user is None:
        # No vault yet: a setup proof. It keeps a one-way hash of the domain password (to refuse the same
        # password as the master password), never the password itself.
        raise ADSetupRequired(ADProof(user_id="", ad_guid=ad_user.guid, login_value=login_value,
                                      username=ad_user.username, created_at=time.time(),
                                      domain_password_hash=crypto.hash_password(domain_password)))

    # 4. Disabled in GrishaKey
    _refuse_disabled(db_connection, user, login_value, ip_address, detail)

    # 5. Username and email come from AD
    _sync_ad_profile(db_connection, user["user_id"], ad_user)

    return ADProof(user_id=user["user_id"], ad_guid=ad_user.guid, login_value=login_value,
                   username=ad_user.username, created_at=time.time())


def ad_unlock(db_connection: sqlite3.Connection, proof: ADProof, master_password: str, ip_address: str | None,
              ad_config: ad.ADConfig, via: str = "web", max_age_seconds: float = AD_WEB_PROOF_SECONDS,
              recheck_ad: bool = True) -> Session:
    # Step 2 of a domain sign-in: the master password unlocks the vault, exactly like a local account.
    # recheck_ad asks AD (service account only, no user password) that the person is still enabled and
    # in the group, so a remembered step 1 never outlives someone's access.
    # Too old, or AD says no → ADProofExpired (the caller goes back to step 1).
    detail = _ad_detail(via)
    login_value = proof.login_value

    if time.time() - proof.created_at > max_age_seconds:
        raise ADProofExpired()

    # Same lockout as the local sign-in
    if _ad_locked(db_connection, login_value, ip_address):
        storage.add_audit(db_connection, "login_locked", ip=ip_address, detail=detail)
        raise AccountLockedError("Too many login attempts")

    ad_user = None
    if recheck_ad:
        try:
            ad_user = ad.check_account(ad_config, proof.ad_guid)
        except ad.ADError:
            storage.add_audit(db_connection, "ad_unreachable", ip=ip_address, detail=detail)
            raise
        if ad_user is None:
            storage.add_audit(db_connection, "login_failed", ip=ip_address,
                              detail=f"{detail}, no longer allowed in the domain")
            raise ADProofExpired()

    user = storage.get_user_by_ad_guid(db_connection, proof.ad_guid)
    if user is None or user["user_id"] != proof.user_id:
        raise ADProofExpired()
    _refuse_disabled(db_connection, user, login_value, ip_address, detail)
    if ad_user is not None:
        _sync_ad_profile(db_connection, user["user_id"], ad_user)

    # The master password, checked exactly like the local sign-in
    if not crypto.verify_password(user["password_hash"], master_password):
        storage.record_login_attempt(db_connection, ip_address, login_value, 0)
        storage.add_audit(db_connection, "login_failed", target_user_id=user["user_id"],
                          ip=ip_address, detail=detail)
        raise InvalidCredentialsError("Incorrect master password")
    session = _open_session(user, master_password)

    # Signed in
    storage.record_login_attempt(db_connection, ip_address, login_value, 1)
    storage.set_last_login(db_connection, user["user_id"], _now())
    storage.add_audit(db_connection, "login_success", actor_user_id=user["user_id"],
                      target_user_id=user["user_id"], ip=ip_address, detail=detail)
    return session


def ad_login(db_connection: sqlite3.Connection, login: str, domain_password: str, master_password: str,
             ip_address: str | None, ad_config: ad.ADConfig, via: str = "web") -> Session:
    # Both steps at once (used right after setting up a vault, and by older extensions that send both
    # passwords). No account yet → ADSetupRequired (the caller asks for a master password).
    proof = ad_verify(db_connection, login, domain_password, ip_address, ad_config, via)
    # AD was asked just now, so no need to ask again
    return ad_unlock(db_connection, proof, master_password, ip_address, ad_config, via, recheck_ad=False)


def ad_create_account(db_connection: sqlite3.Connection, proof: ADProof, master_password: str,
                      ip_address: str | None, ad_config: ad.ADConfig) -> tuple[str, str]:
    # First AD sign-in: creates the account with the master password, using the same key setup as
    # register. proof is ADSetupRequired.proof from step 1 (no password in it).
    # Returns (user_id, recovery code); the code is shown once and never stored.
    # Sign-ups being closed doesn't block this: being in the AD group is the permission.
    login_value = proof.login_value
    detail = "via AD"

    if proof.domain_password_hash is None or time.time() - proof.created_at > AD_WEB_PROOF_SECONDS:
        raise ADProofExpired()

    if _ad_locked(db_connection, login_value, ip_address):
        storage.add_audit(db_connection, "login_locked", ip=ip_address, detail=detail)
        raise AccountLockedError("Too many login attempts")

    # Never trust an earlier step: ask AD again (service account) that they're still enabled and in the group
    try:
        ad_user = ad.check_account(ad_config, proof.ad_guid)
    except ad.ADError:
        storage.add_audit(db_connection, "ad_unreachable", ip=ip_address, detail=detail)
        raise
    if ad_user is None:
        storage.add_audit(db_connection, "login_failed", ip=ip_address,
                          detail=f"{detail}, no longer allowed in the domain")
        raise ADProofExpired()

    if storage.get_user_by_ad_guid(db_connection, ad_user.guid) is not None:
        raise UserExistsError(AD_ALREADY_SET_UP_MESSAGE)
    # A local account with the same email or username is never linked automatically
    if storage.get_user_by_email(db_connection, ad_user.email) is not None:
        storage.add_audit(db_connection, "ad_link_refused", ip=ip_address, detail="email already in use")
        raise UserExistsError(AD_EMAIL_TAKEN_MESSAGE)
    if storage.get_user_id_by_username(db_connection, ad_user.username) is not None:
        storage.add_audit(db_connection, "ad_link_refused", ip=ip_address, detail="username already in use")
        raise UserExistsError(AD_USERNAME_TAKEN_MESSAGE)

    # The master password: different from the domain password, and the normal rules
    if crypto.verify_password(proof.domain_password_hash, master_password):
        raise PasswordComplexityError(AD_SAME_PASSWORD_MESSAGE)
    if len(master_password) < 12:
        raise PasswordComplexityError("Password must be at least 12 characters")
    elif len(master_password) > 256:
        raise PasswordComplexityError("Password must not be more than 256 characters")

    user_id, role = _create_account(db_connection, ad_user.username, ad_user.email, master_password,
                                    ad_guid=ad_user.guid)
    storage.add_audit(db_connection, "register", actor_user_id=user_id, target_user_id=user_id,
                      ip=ip_address, detail="via AD, first account, made admin" if role == "admin" else detail)
    code = create_recovery_code(db_connection, user_id, master_password)
    return user_id, code


def get_profile(db_connection: sqlite3.Connection, user_id: str) -> dict | None:
    # The user's username and email, for the settings page
    user = storage.get_user_by_id(db_connection, user_id)
    if user is None:
        return None
    return {"username": user["username"], "email": user["email"]}


def is_ad_account(db_connection: sqlite3.Connection, user_id: str) -> bool:
    # True if this account signs in through Active Directory
    account = storage.get_user_account(db_connection, user_id)
    return account is not None and account["auth_source"] == "ad"


def verify_master_password(db_connection: sqlite3.Connection, user_id: str, password: str) -> bool:
    # True if this is the user's current master password (used to confirm sensitive actions)
    user = storage.get_user_by_id(db_connection, user_id)
    return user is not None and crypto.verify_password(user["password_hash"], password)


def update_profile(db_connection: sqlite3.Connection, user_id: str, current_password: str,
                   username: str, email: str) -> None:
    # Change username and/or email. Requires the current master password.
    # Wrong password → InvalidCredentialsError. Taken name or email → UserExistsError.
    username = username.strip()
    email = email.strip().lower()

    if not username:
        raise ValueError("Username can't be empty.")
    if "@" not in email or email.startswith("@") or email.endswith("@"):
        raise ValueError("Enter a valid email address.")

    # AD accounts get their username and email from the domain
    if is_ad_account(db_connection, user_id):
        raise ValueError(AD_PROFILE_MANAGED_MESSAGE)

    # Prove it's really them before changing how they sign in
    user = storage.get_user_by_id(db_connection, user_id)
    if user is None or not crypto.verify_password(user["password_hash"], current_password):
        raise InvalidCredentialsError("Current password is incorrect")

    try:
        with db_connection:
            storage.update_user_profile(db_connection, user_id, username, email)
    except sqlite3.IntegrityError as e:
        raise UserExistsError("Username or email already exists") from e


def change_password(db_connection: sqlite3.Connection, user_id: str,
                    old_password: str, new_password: str) -> None:
    # Re-locks the SAME DEK with a key from the new password.
    # Nothing else changes, so vaults, entries, and the private key all keep working.
    if len(new_password) < 12 or len(new_password) > 256:
        raise PasswordComplexityError("Password must be at least 12 and no more than 256 characters long.")

    user = storage.get_user_by_id(db_connection, user_id)
    if user is None:
        raise InvalidCredentialsError("Current password is incorrect")

    # Prove they know the current password
    if not crypto.verify_password(user["password_hash"], old_password):
        raise InvalidCredentialsError("Current password is incorrect")

    # Old password → old KEK → unlock the DEK
    old_kek = crypto.derive_kek(old_password, user["kek_salt"])
    dek = crypto.decrypt(old_kek, user["encrypted_dek_nonce"], user["encrypted_dek"], crypto.user_dek_aad(user_id))

    # New password → new salt → new KEK → lock the same DEK again
    new_salt = crypto.new_salt()
    new_kek = crypto.derive_kek(new_password, new_salt)
    new_dek_nonce, new_encrypted_dek = crypto.encrypt(new_kek, dek, crypto.user_dek_aad(user_id))

    with db_connection:
        storage.update_user_password(
            db_connection,
            user_id=user_id,
            password_hash=crypto.hash_password(new_password),
            kek_salt=new_salt,
            encrypted_dek=new_encrypted_dek,
            encrypted_dek_nonce=new_dek_nonce,
        )

    storage.add_audit(db_connection, "password_changed", actor_user_id=user_id, target_user_id=user_id)


def _lock_dek_with_new_recovery_code(user_id: str, dek: bytes) -> tuple[str, bytes, bytes, bytes]:
    # Makes a new code and locks a copy of the DEK with it.
    # Returns (code, salt, locked DEK, nonce). The code is shown to the user once and never stored.
    code = crypto.new_recovery_code()
    salt = crypto.new_salt()
    recovery_key = crypto.derive_kek(crypto.normalize_recovery_code(code), salt)
    nonce, locked_dek = crypto.encrypt(recovery_key, dek, crypto.user_dek_recovery_aad(user_id))
    return code, salt, locked_dek, nonce


def has_recovery_code(db_connection: sqlite3.Connection, user_id: str) -> bool:
    # True if this user has created a recovery code
    user = storage.get_user_by_id(db_connection, user_id)
    return user is not None and user["recovery_salt"] is not None


def create_recovery_code(db_connection: sqlite3.Connection, user_id: str, password: str) -> str:
    # New recovery code for a signed-in user. Needs the master password to reach the DEK.
    # Any previous code stops working.
    user = storage.get_user_by_id(db_connection, user_id)
    if user is None or not crypto.verify_password(user["password_hash"], password):
        raise InvalidCredentialsError("Current password is incorrect")

    kek = crypto.derive_kek(password, user["kek_salt"])
    dek = crypto.decrypt(kek, user["encrypted_dek_nonce"], user["encrypted_dek"], crypto.user_dek_aad(user_id))

    code, salt, locked_dek, nonce = _lock_dek_with_new_recovery_code(user_id, dek)
    with db_connection:
        storage.update_user_recovery(db_connection, user_id, salt, locked_dek, nonce)
    return code


def recover_account(db_connection: sqlite3.Connection, email: str, code: str, new_password: str,
                    ip_address: str | None = None, ad_config: ad.ADConfig | None = None,
                    domain_password: str | None = None) -> str:
    # Forgot password: the recovery code unlocks the DEK, the DEK gets locked with the new password,
    # and a NEW recovery code is issued (the used one stops working). Returns the new code.
    # domain_password set → an AD account: email is the domain username, and AD must accept the
    # domain password first (someone removed from the domain can't use a recovery code to get back in).
    # The recovery code then resets the MASTER password, as for local accounts.

    # Same lockout as login
    if (storage.count_recent_logins_by_ip_address(db_connection, ip_address, 15) >= MAX_FAILED_LOGIN_ATTEMPTS
            or storage.count_recent_logins_by_email(db_connection, email, 15) >= MAX_FAILED_LOGIN_ATTEMPTS):
        storage.add_audit(db_connection, "login_locked", target_user_id=_user_id_for_email(db_connection, email),
                          ip=ip_address, detail="via recovery")
        raise AccountLockedError("Too many attempts")

    # Same rules as register
    if len(new_password) < 12 or len(new_password) > 256:
        raise PasswordComplexityError("Password must be at least 12 and no more than 256 characters long.")

    if domain_password is not None:
        if ad_config is None:
            raise InvalidCredentialsError("Incorrect username or recovery code")
        ad_user = _ad_check(db_connection, email.strip(), domain_password, ip_address, ad_config, "via recovery (AD)")
        linked = storage.get_user_by_ad_guid(db_connection, ad_user.guid)
        row = None if linked is None else storage.get_user_recovery_by_email(db_connection, linked["email"])
    else:
        row = storage.get_user_recovery_by_email(db_connection, email)
        # AD accounts recover only with their domain password: treated like an unknown email here
        if row is not None and is_ad_account(db_connection, row["user_id"]):
            row = None

    # Unknown email, or no code ever created: same error, same slow work, so neither can be detected
    if row is None or row["recovery_salt"] is None:
        crypto.derive_kek(crypto.normalize_recovery_code(code) or "dummy", crypto.new_salt())
        storage.record_login_attempt(db_connection, ip_address, email, False)
        storage.add_audit(db_connection, "recovery_failed", target_user_id=None if row is None else row["user_id"],
                          ip=ip_address)
        raise InvalidCredentialsError("Incorrect email or recovery code")

    user_id = row["user_id"]
    recovery_key = crypto.derive_kek(crypto.normalize_recovery_code(code), row["recovery_salt"])
    try:
        dek = crypto.decrypt(recovery_key, row["encrypted_dek_recovery_nonce"],
                             row["encrypted_dek_recovery"], crypto.user_dek_recovery_aad(user_id))
    except InvalidTag:
        # Wrong code: the lock won't open
        storage.record_login_attempt(db_connection, ip_address, email, False)
        storage.add_audit(db_connection, "recovery_failed", target_user_id=user_id, ip=ip_address)
        raise InvalidCredentialsError("Incorrect email or recovery code")

    # Disabled accounts can't reset their password either (checked only after the code is verified)
    account = storage.get_user_account(db_connection, user_id)
    if account is not None and account["disabled_at"] is not None:
        storage.record_login_attempt(db_connection, ip_address, email, False)
        storage.add_audit(db_connection, "login_disabled", target_user_id=user_id, ip=ip_address,
                          detail="via recovery")
        raise AccountDisabledError(DISABLED_MESSAGE)

    # Lock the same DEK with the new password
    new_salt = crypto.new_salt()
    new_kek = crypto.derive_kek(new_password, new_salt)
    dek_nonce, encrypted_dek = crypto.encrypt(new_kek, dek, crypto.user_dek_aad(user_id))

    # And with a brand-new recovery code (the old one is used up)
    new_code, recovery_salt, locked_dek, recovery_nonce = _lock_dek_with_new_recovery_code(user_id, dek)

    with db_connection:
        storage.update_user_password(
            db_connection,
            user_id=user_id,
            password_hash=crypto.hash_password(new_password),
            kek_salt=new_salt,
            encrypted_dek=encrypted_dek,
            encrypted_dek_nonce=dek_nonce,
        )
        storage.update_user_recovery(db_connection, user_id, recovery_salt, locked_dek, recovery_nonce)

    storage.record_login_attempt(db_connection, ip_address, email, True)
    storage.add_audit(db_connection, "recovery_used", actor_user_id=user_id, target_user_id=user_id,
                      ip=ip_address)
    return new_code
# JSON API for the browser extension. Mounted by main.py under /api/v1.
# Versioned so old extensions keep working when the API changes later.
from contextlib import contextmanager
from pathlib import Path

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field

from core import ad, auth, generator, match, sessions, sharing, storage, vault


router = APIRouter(prefix="/api/v1")
_db_path: Path | None = None
_ad_config: ad.ADConfig | None = None     # None = local accounts only
_ad_display_name = "Organization"         # shown on the extension's sign-in choice (AD only)

# Word list for passphrases, loaded once (empty if the file is missing), same file as the app
_wordlist = generator.load_wordlist(Path(__file__).resolve().parent / "core" / "wordlists" / "eff_large_wordlist.txt")
# The separators the app offers: dash, space, period, underscore
PASSPHRASE_SEPARATORS = ("-", " ", ".", "_")


def setup(db_path: Path, ad_config: ad.ADConfig | None = None, ad_display_name: str = "Organization") -> None:
    # main.py (and tests) tell the API where the database is, and the AD settings if AD is on
    global _db_path, _ad_config, _ad_display_name
    _db_path = db_path
    _ad_config = ad_config
    _ad_display_name = ad_display_name


@contextmanager
def _db():
    # One connection per request, opened and closed in the same thread
    db_connection = storage.db_connect(_db_path)
    try:
        yield db_connection
    finally:
        db_connection.close()


def _token(authorization: str | None) -> str | None:
    if authorization and authorization.startswith("Bearer "):
        return authorization[7:].strip() or None
    return None


def current_session(authorization: str | None = Header(default=None)):
    # Every protected route needs a valid, unexpired token
    token = _token(authorization)
    session = sessions.get(token) if token else None
    if session is None:
        raise HTTPException(status_code=401, detail="Not signed in")
    return session


class LoginBody(BaseModel):
    email: str = Field(max_length=320)
    password: str = Field(max_length=256)
    # Domain accounts only: "email" holds the domain username and "password" the master password
    domain_password: str | None = Field(default=None, max_length=256)


@router.get("/auth-info")
def auth_info():
    # Unauthenticated: tells the extension whether to show the Domain / Local switch
    if _ad_config is None:
        return {"ad_enabled": False}
    return {"ad_enabled": True, "ad_display_name": _ad_display_name}


@router.post("/login")
def login(body: LoginBody, request: Request):
    # Same checks as the web sign-in: lockout, vague errors, timing-safe
    ip_address = request.client.host if request.client else None
    with _db() as db_connection:
        try:
            if body.domain_password is not None:
                if _ad_config is None:
                    raise auth.InvalidCredentialsError("Incorrect username or password")
                session = auth.ad_login(db_connection, body.email, body.domain_password, body.password,
                                        ip_address, _ad_config, via="extension")
            else:
                session = auth.login(db_connection, body.email, body.password, ip_address, via="extension")
        except auth.InvalidCredentialsError:
            raise HTTPException(status_code=401, detail="Incorrect email or password")
        except auth.AccountDisabledError:
            raise HTTPException(status_code=403, detail=auth.DISABLED_MESSAGE)
        except ad.ADError:
            raise HTTPException(status_code=503, detail="Can't reach the domain right now.")
        except auth.ADSetupRequired:
            # The vault is set up on the website, where the recovery code can be shown
            raise HTTPException(status_code=409, detail="Sign in on the website first to set up your vault.")
        except auth.AccountLockedError:
            raise HTTPException(
                status_code=429,
                detail="Too many sign-in attempts. Wait 15 minutes and try again.",
                headers={"Retry-After": "900"},
            )
    return {"token": sessions.create(session), "expires_in": sessions.TIMEOUT_SECONDS}


class ADVerifyBody(BaseModel):
    username: str = Field(max_length=320)
    domain_password: str = Field(max_length=256)


class ADUnlockBody(BaseModel):
    proof: str = Field(max_length=200)
    master_password: str = Field(max_length=256)


class ADForgetBody(BaseModel):
    proof: str = Field(max_length=200)


def _locked_error() -> HTTPException:
    return HTTPException(status_code=429, detail="Too many sign-in attempts. Wait 15 minutes and try again.",
                         headers={"Retry-After": "900"})


@router.post("/ad/verify")
def ad_verify(body: ADVerifyBody, request: Request):
    # Domain sign-in, step 1: AD checks the username and domain password.
    # Returns a proof token (no password in it) that step 2 sends with the master password.
    # The extension keeps it in memory-only session storage, so it's gone when the browser closes.
    if _ad_config is None:
        raise HTTPException(status_code=404, detail="Not found")
    ip_address = request.client.host if request.client else None
    with _db() as db_connection:
        try:
            proof = auth.ad_verify(db_connection, body.username, body.domain_password, ip_address, _ad_config,
                                   via="extension")
        except auth.InvalidCredentialsError:
            raise HTTPException(status_code=401, detail="Incorrect username or password")
        except auth.AccountDisabledError:
            raise HTTPException(status_code=403, detail=auth.DISABLED_MESSAGE)
        except ad.ADError:
            raise HTTPException(status_code=503, detail=f"Can't reach {_ad_display_name} right now.")
        except auth.ADSetupRequired:
            # The vault is set up on the website, where the recovery code can be shown
            raise HTTPException(status_code=409, detail="Sign in on the website first to set up your vault.")
        except auth.AccountLockedError:
            raise _locked_error()
    return {"proof": sessions.create_ad_proof(proof), "username": proof.username}


@router.post("/ad/unlock")
def ad_unlock(body: ADUnlockBody, request: Request):
    # Domain sign-in, step 2: the master password unlocks the vault.
    # 412 = the proof is unknown, expired, or AD no longer allows this person in: go back to step 1.
    if _ad_config is None:
        raise HTTPException(status_code=404, detail="Not found")
    proof = sessions.get_ad_proof(body.proof)
    if proof is None:
        raise HTTPException(status_code=412, detail=f"Sign in with your {_ad_display_name} account again.")
    ip_address = request.client.host if request.client else None
    with _db() as db_connection:
        try:
            # Remembered for up to the session lifetime; AD is asked again every time (service account only)
            session = auth.ad_unlock(db_connection, proof, body.master_password, ip_address, _ad_config,
                                     via="extension", max_age_seconds=sessions.MAX_LIFETIME_SECONDS,
                                     recheck_ad=True)
        except auth.ADProofExpired:
            sessions.destroy_ad_proof(body.proof)
            raise HTTPException(status_code=412, detail=f"Sign in with your {_ad_display_name} account again.")
        except auth.InvalidCredentialsError:
            raise HTTPException(status_code=401, detail="Incorrect master password")
        except auth.AccountDisabledError:
            sessions.destroy_ad_proof(body.proof)
            raise HTTPException(status_code=403, detail=auth.DISABLED_MESSAGE)
        except ad.ADError:
            raise HTTPException(status_code=503, detail=f"Can't reach {_ad_display_name} right now.")
        except auth.AccountLockedError:
            raise _locked_error()
    return {"token": sessions.create(session), "expires_in": sessions.TIMEOUT_SECONDS}


@router.post("/ad/forget")
def ad_forget(body: ADForgetBody):
    # "Use a different account" or Sign out: the remembered domain step ends now
    sessions.destroy_ad_proof(body.proof)
    return {"ok": True}


@router.post("/logout")
def logout(authorization: str | None = Header(default=None)):
    token = _token(authorization)
    if token:
        sessions.destroy(token)
    return {"ok": True}


@router.get("/logins")
def logins_for_page(url: str, session=Depends(current_session)):
    # Logins that match this page. Titles and usernames only, never passwords.
    with _db() as db_connection:
        vaults = sharing.list_vaults(db_connection, session)
        entries = vault.list_entries(db_connection, session)
    names = {v.vault_id: v.name for v in vaults}
    owned = {v.vault_id for v in vaults if v.is_owner}
    found = [e for e in entries if match.url_matches(e.url, url)]
    found.sort(key=lambda e: e.title.lower())
    return [
        {"id": e.vault_entry_id, "title": e.title, "username": e.username or "",
         "vault": names.get(e.vault_id, "Shared with you"), "can_edit": e.can_edit,
         "can_delete": e.vault_id in owned}
        for e in found
    ]


@router.get("/logins/search")
def search_logins(q: str = Query(min_length=1, max_length=100),
                  url: str | None = Query(default=None, max_length=2048),
                  session=Depends(current_session)):
    # Search every login the user can open, by title, username, or website.
    # Never returns passwords. "matches_site" says whether it belongs to the page in `url`.
    term = q.strip().lower()
    with _db() as db_connection:
        vaults = sharing.list_vaults(db_connection, session)
        entries = vault.list_entries(db_connection, session)
    names = {v.vault_id: v.name for v in vaults}
    owned = {v.vault_id for v in vaults if v.is_owner}
    found = [e for e in entries
             if term in e.title.lower() or term in (e.username or "").lower() or term in (e.url or "").lower()]
    found.sort(key=lambda e: e.title.lower())
    return [
        {"id": e.vault_entry_id, "title": e.title, "username": e.username or "",
         "vault": names.get(e.vault_id, "Shared with you"),
         "site": match.host_of(e.url) or "",
         "matches_site": bool(url) and match.url_matches(e.url, url),
         "can_edit": e.can_edit, "can_delete": e.vault_id in owned}
        for e in found[:50]
    ]


@router.get("/logins/{entry_id}/password")
def login_password(entry_id: str, response: Response, session=Depends(current_session)):
    # One password, only when the user clicks copy. Never cached.
    response.headers["Cache-Control"] = "no-store"
    with _db() as db_connection:
        entry = vault.get_entry(db_connection, session, entry_id)
    if entry is None:
        # Same answer for "doesn't exist" and "not yours"
        raise HTTPException(status_code=404, detail="Not found")
    return {"password": entry.password or ""}


class NewVaultBody(BaseModel):
    name: str = Field(min_length=1, max_length=100)


class NewLoginBody(BaseModel):
    vault_id: str = Field(min_length=1, max_length=64)
    title: str = Field(min_length=1, max_length=200)
    url: str = Field(default="", max_length=2048)
    username: str = Field(default="", max_length=320)
    password: str = Field(default="", max_length=1024)
    notes: str = Field(default="", max_length=10000)


class EditLoginBody(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    url: str = Field(default="", max_length=2048)
    username: str = Field(default="", max_length=320)
    password: str = Field(default="", max_length=1024)
    notes: str = Field(default="", max_length=10000)


class RenameVaultBody(BaseModel):
    name: str = Field(min_length=1, max_length=100)


@router.get("/logins/{entry_id}")
def login_details(entry_id: str, session=Depends(current_session)):
    # Details for the edit form. No password here; it's fetched separately when needed.
    with _db() as db_connection:
        entry = vault.get_entry(db_connection, session, entry_id)
    if entry is None:
        raise HTTPException(status_code=404, detail="Not found")
    return {"id": entry.vault_entry_id, "title": entry.title, "url": entry.url or "",
            "username": entry.username or "", "notes": entry.notes or "", "can_edit": entry.can_edit}


@router.put("/logins/{entry_id}")
def edit_login(entry_id: str, body: EditLoginBody, session=Depends(current_session)):
    # Same rules as the app: you need edit rights on this login
    with _db() as db_connection:
        try:
            updated = vault.update_entry(db_connection, session, entry_id, body.title.strip(),
                                         body.url.strip(), body.username.strip(), body.password,
                                         body.notes)
        except PermissionError as err:
            raise HTTPException(status_code=403, detail=str(err) or "You can't edit this login.")
        except ValueError as err:
            raise HTTPException(status_code=400, detail=str(err))
    if not updated:
        # Same answer for "doesn't exist" and "not yours"
        raise HTTPException(status_code=404, detail="Not found")
    return {"ok": True}


@router.delete("/logins/{entry_id}")
def trash_login(entry_id: str, session=Depends(current_session)):
    # Moves the login to the Trash (restorable in the app). Only the vault owner can do this.
    with _db() as db_connection:
        try:
            moved = vault.trash_entry(db_connection, session, entry_id)
        except PermissionError as err:
            raise HTTPException(status_code=403, detail=str(err) or "Only the vault owner can delete this login.")
        except LookupError:
            raise HTTPException(status_code=404, detail="Not found")
    if moved is False:
        raise HTTPException(status_code=404, detail="Not found")
    return {"ok": True}


@router.get("/vaults")
def list_vaults(session=Depends(current_session)):
    # The user's vaults, and whether they can add to each
    with _db() as db_connection:
        vaults = sharing.list_vaults(db_connection, session)
    return [{"id": v.vault_id, "name": v.name, "can_edit": v.can_edit, "is_owner": v.is_owner}
            for v in vaults]


@router.post("/vaults", status_code=201)
def create_vault(body: NewVaultBody, session=Depends(current_session)):
    # Same rules as the app: name required, no duplicate names among your own vaults
    with _db() as db_connection:
        try:
            vault_id = sharing.create_vault(db_connection, session, body.name)
        except ValueError as err:
            raise HTTPException(status_code=400, detail=str(err))
    return {"id": vault_id, "name": body.name.strip()}


@router.patch("/vaults/{vault_id}")
def rename_vault(vault_id: str, body: RenameVaultBody, session=Depends(current_session)):
    # Same rules as the app: owner only, no duplicate names
    with _db() as db_connection:
        try:
            sharing.rename_vault(db_connection, session, vault_id, body.name.strip())
        except PermissionError as err:
            raise HTTPException(status_code=403, detail=str(err) or "Only the owner can rename this vault.")
        except LookupError:
            raise HTTPException(status_code=404, detail="Not found")
        except ValueError as err:
            raise HTTPException(status_code=400, detail=str(err))
    return {"id": vault_id, "name": body.name.strip()}


@router.post("/logins", status_code=201)
def create_login(body: NewLoginBody, session=Depends(current_session)):
    # Same rules as the app: title required, and you must be able to edit the vault
    with _db() as db_connection:
        try:
            entry_id = vault.add_entry(db_connection, session, body.vault_id, body.title.strip(),
                                       body.url.strip(), body.username.strip(), body.password,
                                       body.notes)
        except PermissionError as err:
            raise HTTPException(status_code=403, detail=str(err) or "You can't add logins to that vault.")
        except ValueError as err:
            raise HTTPException(status_code=400, detail=str(err))
    return {"id": entry_id}


@router.get("/generate")
def generate(length: int = 20, upper: bool = True, lower: bool = True,
             digits: bool = True, symbols: bool = True, session=Depends(current_session)):
    # A strong password from the same generator the app uses, with the chosen character sets
    if not (upper or lower or digits or symbols):
        raise HTTPException(status_code=400, detail="Pick at least one type of character.")
    try:
        password = generator.generate_password(length, upper=upper, lower=lower,
                                               digits=digits, symbols=symbols)
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err))
    return {"password": password}


@router.get("/generate-passphrase")
def generate_passphrase(words: int = 5, separator: str = "-", capitalize: bool = True,
                        number: bool = True, session=Depends(current_session)):
    # Random words from the EFF list, with the same options as the app's generator page
    if not _wordlist:
        raise HTTPException(status_code=503, detail="Passphrases need the word list file on the server.")
    if separator not in PASSPHRASE_SEPARATORS:
        raise HTTPException(status_code=400, detail="Pick a dash, space, period, or underscore.")
    try:
        passphrase = generator.generate_passphrase(_wordlist, count=words, separator=separator,
                                                   capitalize=capitalize, include_number=number)
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err))
    return {"password": passphrase}

import uuid

from fastapi import FastAPI
from fastapi.testclient import TestClient
from ldap3 import BASE, MODIFY_REPLACE, MOCK_SYNC, OFFLINE_AD_2012_R2, Connection, Server
from ldap3.utils.conv import escape_filter_chars
import pytest

import api
from core import ad, admin, auth, sharing, storage, vault


BASE_DN = "DC=ex,DC=local"
GROUP = "CN=GrishaKey Users,OU=Groups,DC=ex,DC=local"
SVC_DN = "CN=svc-grishakey,OU=Service,DC=ex,DC=local"
SVC_PW = "Svc-Pass-123!"
MARIA_DN = "CN=Maria Lopez,OU=People,DC=ex,DC=local"
MARIA_PW = "Domain-Pass-1!"
MARIA_NEW_PW = "Domain-Pass-2!"
LOCAL_PW = "c0rrect1horseb@ttery"
MARIA_GUID = uuid.UUID("12345678-1234-5678-1234-567812345678")
USERS_OU = "OU=Users,DC=ex,DC=local"
STAFF_OU = "OU=Staff,OU=Users,DC=ex,DC=local"
OTHER_OU = "OU=Other,DC=ex,DC=local"


def make_server():
    # ldap3's fake AD: a service account, maria (in the group), bob (not in the group),
    # dina (disabled in AD), and nomail (no mail attribute, so the UPN is used)
    server = Server("fake", get_info=OFFLINE_AD_2012_R2)
    seed = Connection(server, user=SVC_DN, password=SVC_PW, client_strategy=MOCK_SYNC)
    seed.strategy.add_entry(SVC_DN, {"objectClass": ["top", "user"], "sAMAccountName": "svc-grishakey",
                                     "userPassword": SVC_PW})

    def person(dn, sam, password, member=True, uac=512, mail=None, guid=None):
        attributes = {"objectClass": ["top", "user"], "sAMAccountName": sam,
                      "userPrincipalName": f"{sam}@ex.local", "displayName": sam.title(),
                      "userAccountControl": uac, "userPassword": password,
                      "objectGUID": (guid or uuid.uuid4()).bytes_le}
        if mail:
            attributes["mail"] = mail
        if member:
            attributes["memberOf"] = GROUP
        seed.strategy.add_entry(dn, attributes)

    person(MARIA_DN, "maria", MARIA_PW, mail="Maria@ex.com", guid=MARIA_GUID)
    person("CN=Bob,OU=People,DC=ex,DC=local", "bob", "Bob-Pass-1!", member=False, mail="bob@ex.com")
    person("CN=Dina,OU=People,DC=ex,DC=local", "dina", "Dina-Pass-1!", uac=512 | 0x2, mail="dina@ex.com")
    person("CN=No Mail,OU=People,DC=ex,DC=local", "nomail", "NoMail-Pass-1!")

    # OUs for the AD_USER_OU tests: OU=Users with a sub-OU OU=Staff, and a different OU=Other
    for ou in (USERS_OU, STAFF_OU, OTHER_OU):
        seed.strategy.add_entry(ou, {"objectClass": ["top", "organizationalUnit"], "ou": ou.split(",")[0][3:]})
    # Fixed GUID with every byte under 0x80: the fake server mishandles higher bytes in a GUID search
    person(f"CN=Olga,{USERS_OU}", "olga", "Olga-Pass-1!", member=False, mail="olga@ex.com",
           guid=uuid.UUID("11223344-5566-7711-2233-445566771122"))                         # OU only
    person(f"CN=Uma,{USERS_OU}", "uma", "Uma-Pass-1!", mail="uma@ex.com")                       # OU and group
    person(f"CN=Sam,{STAFF_OU}", "sam", "Sam-Pass-1!", member=False, mail="sam@ex.com")         # sub-OU
    person(f"CN=Otto,{OTHER_OU}", "otto", "Otto-Pass-1!", mail="otto@ex.com")                   # other OU
    person(f"CN=Dora,{USERS_OU}", "dora", "Dora-Pass-1!", uac=512 | 0x2, mail="dora@ex.com")    # disabled
    return server


def fake_group_check(connection, config, user_dn):
    # The fake server can't evaluate the nested-group rule (1.2.840.113556.1.4.1941),
    # so tests check direct membership instead. Production uses the real nested rule.
    connection.search(user_dn, f"(memberOf={escape_filter_chars(config.required_group)})", BASE, attributes=[])
    return any(item.get("type") == "searchResEntry" for item in connection.response or [])


def config(bind_password=SVC_PW, required_group=GROUP, user_ous=None):
    return ad.ADConfig(server="fake", base_dn=BASE_DN, bind_user=SVC_DN, bind_password=bind_password,
                       ca_cert="", required_group=required_group, user_ous=user_ous or [])


def check(server, login, password, cfg=None):
    return ad.authenticate(cfg or config(), login, password, server,
                           client_strategy=MOCK_SYNC, group_check=fake_group_check)


def set_ad_password(server, dn, new_password):
    # The domain changes a user's password
    conn = Connection(server, user=SVC_DN, password=SVC_PW, client_strategy=MOCK_SYNC)
    conn.bind()
    conn.modify(dn, {"userPassword": [(MODIFY_REPLACE, [new_password])]})


@pytest.fixture
def server():
    return make_server()


@pytest.fixture
def db(tmp_path, server, monkeypatch):
    # A fresh DB, and auth's calls to AD go to the fake domain
    real = ad.authenticate

    def fake_authenticate(cfg, login, password, *args, **kwargs):
        return real(cfg, login, password, server, client_strategy=MOCK_SYNC, group_check=fake_group_check)

    monkeypatch.setattr(ad, "authenticate", fake_authenticate)
    real_check = ad.check_account

    def fake_check_account(cfg, guid, *args, **kwargs):
        return real_check(cfg, guid, server, client_strategy=MOCK_SYNC, group_check=fake_group_check)

    monkeypatch.setattr(ad, "check_account", fake_check_account)
    db_connection = storage.db_connect(tmp_path / "test.db")
    storage.create_tables(db_connection)
    yield db_connection
    db_connection.close()


def all_audit(db_connection):
    return [dict(row) for row in db_connection.execute("SELECT * FROM audit_log")]


# ========== core/ad.py ==========

class Test_Authenticate:
    def test_correct_password(self, server):
        user = check(server, "maria", MARIA_PW)
        assert isinstance(user, ad.ADUser)
        assert user.dn == MARIA_DN and user.username == "maria"
        assert user.email == "maria@ex.com"
        assert user.guid == MARIA_GUID.bytes_le.hex()

    def test_wrong_password(self, server):
        assert check(server, "maria", "not-the-password") is None

    def test_unknown_user(self, server):
        assert check(server, "nobody", MARIA_PW) is None

    # Empty password = anonymous bind, which can "succeed": refused before any connection is made
    def test_empty_password_never_binds(self, server, monkeypatch):
        def no_connections(*args, **kwargs):
            raise AssertionError("no bind may be attempted")
        monkeypatch.setattr(ad, "Connection", no_connections)
        assert check(server, "maria", "") is None
        assert check(server, "", MARIA_PW) is None
        assert check(server, "   ", MARIA_PW) is None

    def test_disabled_in_ad(self, server):
        assert check(server, "dina", "Dina-Pass-1!") is None

    def test_not_in_group(self, server):
        assert check(server, "bob", "Bob-Pass-1!") is None

    # Disabled or outside the group: refused BEFORE the password bind (never adds to AD's lockout count)
    def test_removed_users_never_reach_the_password_bind(self, server, monkeypatch):
        binds = []
        real_connection = ad.Connection

        def counting(server_, user=None, password=None, **kwargs):
            binds.append(user)
            return real_connection(server_, user=user, password=password, **kwargs)

        monkeypatch.setattr(ad, "Connection", counting)
        check(server, "bob", "Bob-Pass-1!")
        check(server, "dina", "Dina-Pass-1!")
        assert binds == [SVC_DN, SVC_DN]

    def test_sign_in_by_sam_upn_and_email(self, server):
        for login in ("maria", "maria@ex.local", "Maria@ex.com"):
            user = check(server, login, MARIA_PW)
            assert user is not None and user.dn == MARIA_DN

    def test_upn_used_when_mail_is_empty(self, server):
        assert check(server, "nomail", "NoMail-Pass-1!").email == "nomail@ex.local"

    # Filter injection: escaped, so it matches nothing (not everyone)
    def test_filter_injection_is_escaped(self, server):
        assert check(server, "*)(objectClass=*", MARIA_PW) is None
        assert check(server, "*", MARIA_PW) is None
        assert check(server, "mar*", MARIA_PW) is None

    def test_service_account_failure_raises(self, server):
        with pytest.raises(ad.ADError):
            check(server, "maria", MARIA_PW, cfg=config(bind_password="wrong"))

    # Production settings: LDAPS on 636 with the certificate checked, never plain LDAP
    def test_real_server_uses_ldaps_with_cert_check(self, tmp_path):
        import ssl
        ca = tmp_path / "ca.pem"
        ca.write_text("")
        cfg = ad.ADConfig("dc01.ex.local", BASE_DN, SVC_DN, SVC_PW, str(ca), GROUP)
        built = ad._server(cfg)
        assert built.port == 636 and built.ssl is True
        assert built.tls.validate == ssl.CERT_REQUIRED and built.tls.ca_certs_file == str(ca)

    # The service account password never shows up in a printed config
    def test_config_repr_hides_password(self):
        assert SVC_PW not in repr(config())





# ========== Who may sign in: AD_USER_OU and/or AD_REQUIRED_GROUP ==========

class Test_User_OU:
    def test_ou_only(self, server):
        cfg = config(required_group=None, user_ous=[USERS_OU])
        assert check(server, "olga", "Olga-Pass-1!", cfg).username == "olga"     # in the OU, no group
        assert check(server, "sam", "Sam-Pass-1!", cfg).username == "sam"        # in a sub-OU
        assert check(server, "otto", "Otto-Pass-1!", cfg) is None                # a different OU
        assert check(server, "maria", MARIA_PW, cfg) is None                     # not in the OU

    def test_group_only_works_as_before(self, server):
        cfg = config(required_group=GROUP, user_ous=[])
        assert check(server, "maria", MARIA_PW, cfg) is not None
        assert check(server, "otto", "Otto-Pass-1!", cfg) is not None
        assert check(server, "olga", "Olga-Pass-1!", cfg) is None                # not in the group
        assert check(server, "bob", "Bob-Pass-1!", cfg) is None

    def test_both_must_match(self, server):
        cfg = config(required_group=GROUP, user_ous=[USERS_OU])
        assert check(server, "olga", "Olga-Pass-1!", cfg) is None                # in the OU, not the group
        assert check(server, "otto", "Otto-Pass-1!", cfg) is None                # in the group, not the OU
        assert check(server, "uma", "Uma-Pass-1!", cfg).username == "uma"        # in both

    def test_several_ous(self, server):
        cfg = config(required_group=None, user_ous=ad.parse_user_ous(f" {OTHER_OU} ; ; {STAFF_OU};"))
        assert cfg.user_ous == [OTHER_OU, STAFF_OU]
        assert check(server, "otto", "Otto-Pass-1!", cfg) is not None
        assert check(server, "sam", "Sam-Pass-1!", cfg) is not None
        assert check(server, "olga", "Olga-Pass-1!", cfg) is None                # OU=Users itself isn't listed

    def test_overlapping_ous_still_find_one_user(self, server):
        cfg = config(required_group=None, user_ous=[USERS_OU, STAFF_OU])
        assert check(server, "sam", "Sam-Pass-1!", cfg).username == "sam"

    def test_disabled_user_inside_the_ou_is_refused(self, server):
        cfg = config(required_group=None, user_ous=[USERS_OU])
        assert check(server, "dora", "Dora-Pass-1!", cfg) is None

    def test_wrong_password_inside_the_ou_is_refused(self, server):
        cfg = config(required_group=None, user_ous=[USERS_OU])
        assert check(server, "olga", "wrong", cfg) is None

    def test_moved_out_of_the_ou_ends_a_remembered_sign_in(self, server):
        cfg = config(required_group=None, user_ous=[USERS_OU])
        olga = check(server, "olga", "Olga-Pass-1!", cfg)
        assert ad.check_account(cfg, olga.guid, server, client_strategy=MOCK_SYNC,
                                group_check=fake_group_check) is not None
        conn = Connection(server, user=SVC_DN, password=SVC_PW, client_strategy=MOCK_SYNC)
        conn.bind()
        conn.modify_dn(f"CN=Olga,{USERS_OU}", "CN=Olga", new_superior=OTHER_OU)
        assert check(server, "olga", "Olga-Pass-1!", cfg) is None
        assert ad.check_account(cfg, olga.guid, server, client_strategy=MOCK_SYNC,
                                group_check=fake_group_check) is None


class Test_Config_From_Settings:
    def settings(self, tmp_path, **extra):
        ca = tmp_path / "ca.cer"
        ca.write_text("dummy")
        values = {"AD_SERVER": "dc01.ex.local", "AD_BASE_DN": BASE_DN, "AD_BIND_USER": "svc@ex.local",
                  "AD_BIND_PASSWORD": SVC_PW, "AD_CA_CERT": str(ca), "AD_REQUIRED_GROUP": "", "AD_USER_OU": ""}
        values.update(extra)
        return values

    def test_neither_ou_nor_group_refused(self, tmp_path):
        with pytest.raises(ValueError, match="Set AD_USER_OU, AD_REQUIRED_GROUP, or both"):
            ad.config_from_settings(self.settings(tmp_path))
        with pytest.raises(ValueError, match="Set AD_USER_OU"):
            ad.config_from_settings(self.settings(tmp_path, AD_USER_OU=" ; ;", AD_REQUIRED_GROUP="  "))

    def test_ou_only(self, tmp_path):
        cfg = ad.config_from_settings(self.settings(tmp_path, AD_USER_OU=f"{USERS_OU}; {OTHER_OU} "))
        assert cfg.user_ous == [USERS_OU, OTHER_OU] and cfg.required_group is None

    def test_group_only(self, tmp_path):
        cfg = ad.config_from_settings(self.settings(tmp_path, AD_REQUIRED_GROUP=GROUP))
        assert cfg.user_ous == [] and cfg.required_group == GROUP

    def test_missing_settings_and_ca_file(self, tmp_path):
        with pytest.raises(ValueError, match="AD_SERVER"):
            ad.config_from_settings(self.settings(tmp_path, AD_SERVER="", AD_USER_OU=USERS_OU))
        with pytest.raises(ValueError, match="AD_CA_CERT file not found"):
            ad.config_from_settings(self.settings(tmp_path, AD_CA_CERT=str(tmp_path / "nope.cer"),
                                                  AD_USER_OU=USERS_OU))
        assert SVC_PW not in repr(ad.config_from_settings(self.settings(tmp_path, AD_USER_OU=USERS_OU)))


# ========== core/auth.py with AD ==========

MASTER_PW = "Vault-Master-Pass-42!"


def setup_proof(db_connection, login="maria", domain_password=MARIA_PW):
    # Step 1 for someone with no vault yet: "set up your vault", with a proof that holds no password
    with pytest.raises(auth.ADSetupRequired) as info:
        auth.ad_verify(db_connection, login, domain_password, None, config())
    return info.value.proof


def create(db_connection, login="maria", domain_password=MARIA_PW, master_password=MASTER_PW):
    # First AD sign-in: step 1 says "set up your vault", then the account is created from its proof
    proof = setup_proof(db_connection, login, domain_password)
    return auth.ad_create_account(db_connection, proof, master_password, None, config())


def ad_login(db_connection, login="maria", domain_password=MARIA_PW, master_password=MASTER_PW, ip=None, **kwargs):
    return auth.ad_login(db_connection, login, domain_password, master_password, ip, config(), **kwargs)


def failed_attempts(db_connection, login="maria"):
    return storage.count_recent_logins_by_email(db_connection, login, 15)


class Test_AD_Login:
    def test_setup_then_sign_in_and_vault_works(self, db):
        user_id, code = create(db)
        account = storage.get_user_account(db, user_id)
        assert account["auth_source"] == "ad" and account["ad_guid"] == MARIA_GUID.bytes_le.hex()
        assert account["username"] == "maria"
        assert account["role"] == "admin"           # first account on the install
        assert code and auth.has_recovery_code(db, user_id)
        assert auth.get_profile(db, user_id)["email"] == "maria@ex.com"

        session = ad_login(db)
        assert session.user_id == user_id
        vaults = sharing.list_vaults(db, session)
        assert [v.name for v in vaults] == ["Personal"]
        entry_id = vault.add_entry(db, session, vaults[0].vault_id, "Gmail", "", "maria", "Gm-Pass-9!", "")
        assert vault.get_entry(db, session, entry_id).password == "Gm-Pass-9!"
        details = {r["action"]: r["detail"] for r in all_audit(db)}
        assert details["register"].startswith("via AD") and details["login_success"] == "via AD"

    def test_second_account_is_a_user_and_sign_ups_closed_dont_block(self, db):
        auth.register(db, "jon", "jon@gmail.com", LOCAL_PW)
        storage.set_setting(db, "registration_open", "false")
        user_id, _code = create(db)
        assert storage.get_user_account(db, user_id)["role"] == "user"

    def test_cannot_set_up_twice(self, db):
        proof = setup_proof(db)
        auth.ad_create_account(db, proof, MASTER_PW, None, config())
        with pytest.raises(auth.UserExistsError):
            auth.ad_create_account(db, proof, "Another-Master-77!", None, config())

    def test_wrong_domain_password_never_reaches_setup(self, db):
        with pytest.raises(auth.InvalidCredentialsError):
            auth.ad_verify(db, "maria", "Wrong-Domain-9!", None, config())
        assert storage.count_users(db) == 0

    def test_setup_proof_holds_no_password(self, db):
        proof = setup_proof(db)
        assert MARIA_PW not in repr(proof) and MARIA_PW not in str(vars(proof))
        assert proof.domain_password_hash and proof.domain_password_hash != MARIA_PW

    def test_setup_proof_expires(self, db):
        proof = setup_proof(db)
        proof.created_at -= auth.AD_WEB_PROOF_SECONDS + 1
        with pytest.raises(auth.ADProofExpired):
            auth.ad_create_account(db, proof, MASTER_PW, None, config())
        assert storage.count_users(db) == 0

    def test_setup_rechecks_ad(self, db, server):
        proof = setup_proof(db)
        conn = Connection(server, user=SVC_DN, password=SVC_PW, client_strategy=MOCK_SYNC)
        conn.bind()
        conn.modify(MARIA_DN, {"userAccountControl": [(MODIFY_REPLACE, [512 | 0x2])]})
        with pytest.raises(auth.ADProofExpired):
            auth.ad_create_account(db, proof, MASTER_PW, None, config())
        assert storage.count_users(db) == 0

    def test_master_equal_to_domain_password_refused(self, db):
        with pytest.raises(auth.PasswordComplexityError, match="different from your domain password"):
            auth.ad_create_account(db, setup_proof(db), MARIA_PW, None, config())
        assert storage.count_users(db) == 0

    def test_master_password_rules_apply(self, db):
        with pytest.raises(auth.PasswordComplexityError):
            auth.ad_create_account(db, setup_proof(db), "short", None, config())
        assert storage.count_users(db) == 0

    def test_local_account_with_same_email_is_refused_and_not_linked(self, db):
        local_id = auth.register(db, "maria-local", "maria@ex.com", LOCAL_PW)
        with pytest.raises(auth.UserExistsError, match="Ask an administrator"):
            auth.ad_create_account(db, setup_proof(db), MASTER_PW, None, config())
        assert storage.get_user_account(db, local_id)["auth_source"] == "local"
        assert storage.count_users(db) == 1

    def test_wrong_domain_password_counts_toward_lockout(self, db):
        create(db)
        with pytest.raises(auth.InvalidCredentialsError):
            ad_login(db, domain_password="Wrong-Domain-9!")
        assert failed_attempts(db) == 1

    def test_ad_error_does_not_count(self, db):
        create(db)
        with pytest.raises(ad.ADError):
            auth.ad_login(db, "maria", MARIA_PW, MASTER_PW, None, config(bind_password="wrong"))
        assert failed_attempts(db) == 0

    def test_wrong_master_password_counts_toward_lockout(self, db):
        create(db)
        with pytest.raises(auth.InvalidCredentialsError):
            ad_login(db, master_password="Wrong-Master-99!")
        assert failed_attempts(db) == 1

    def test_lockout(self, db):
        create(db)
        for _ in range(auth.MAX_FAILED_LOGIN_ATTEMPTS):
            with pytest.raises(auth.InvalidCredentialsError):
                ad_login(db, master_password="Wrong-Master-99!")
        with pytest.raises(auth.AccountLockedError):
            ad_login(db)

    def test_domain_password_never_unlocks_the_vault(self, db):
        create(db)
        with pytest.raises(auth.InvalidCredentialsError):
            ad_login(db, master_password=MARIA_PW)

    def test_ad_password_change_does_not_touch_the_vault(self, db, server):
        user_id, _code = create(db)
        session = ad_login(db)
        personal = sharing.list_vaults(db, session)[0].vault_id
        entry_id = vault.add_entry(db, session, personal, "Bank", "", "maria", "Bank-Pass-5!", "")
        before = dict(storage.get_user_by_id(db, user_id))

        set_ad_password(server, MARIA_DN, MARIA_NEW_PW)
        with pytest.raises(auth.InvalidCredentialsError):
            ad_login(db)                                    # the old domain password no longer works
        session = ad_login(db, domain_password=MARIA_NEW_PW)
        assert vault.get_entry(db, session, entry_id).password == "Bank-Pass-5!"
        after = dict(storage.get_user_by_id(db, user_id))
        for column in ("password_hash", "kek_salt", "encrypted_dek", "encrypted_dek_nonce"):
            assert before[column] == after[column]

    def test_disabled_in_ad_blocks_even_with_master_password(self, db, server):
        create(db)
        conn = Connection(server, user=SVC_DN, password=SVC_PW, client_strategy=MOCK_SYNC)
        conn.bind()
        conn.modify(MARIA_DN, {"userAccountControl": [(MODIFY_REPLACE, [512 | 0x2])]})
        with pytest.raises(auth.InvalidCredentialsError):
            ad_login(db)

    def test_removed_from_group_blocks(self, db, server):
        create(db)
        conn = Connection(server, user=SVC_DN, password=SVC_PW, client_strategy=MOCK_SYNC)
        conn.bind()
        conn.modify(MARIA_DN, {"memberOf": [(MODIFY_REPLACE, [])]})
        with pytest.raises(auth.InvalidCredentialsError):
            ad_login(db)

    def test_not_in_group_cannot_set_up(self, db):
        with pytest.raises(auth.InvalidCredentialsError):
            auth.ad_verify(db, "bob", "Bob-Pass-1!", None, config())

    # ----- two steps: ad_verify, then ad_unlock -----

    def test_two_steps(self, db):
        user_id, _code = create(db)
        proof = auth.ad_verify(db, "maria", MARIA_PW, None, config())
        assert proof.user_id == user_id and proof.username == "maria"
        assert MARIA_PW not in repr(proof) and proof.domain_password_hash is None
        session = auth.ad_unlock(db, proof, MASTER_PW, None, config())
        assert session.user_id == user_id

    def test_step_one_alone_signs_nobody_in(self, db):
        create(db)
        auth.ad_verify(db, "maria", MARIA_PW, None, config())
        assert not [r for r in all_audit(db) if r["action"] == "login_success"]

    def test_wrong_master_password_keeps_the_proof_usable(self, db):
        create(db)
        proof = auth.ad_verify(db, "maria", MARIA_PW, None, config())
        with pytest.raises(auth.InvalidCredentialsError):
            auth.ad_unlock(db, proof, "Wrong-Master-99!", None, config())
        assert failed_attempts(db) == 1
        assert auth.ad_unlock(db, proof, MASTER_PW, None, config()).user_id

    def test_unlock_refuses_an_old_proof(self, db):
        create(db)
        proof = auth.ad_verify(db, "maria", MARIA_PW, None, config())
        proof.created_at -= auth.AD_WEB_PROOF_SECONDS + 1
        with pytest.raises(auth.ADProofExpired):
            auth.ad_unlock(db, proof, MASTER_PW, None, config())

    def test_remembered_proof_rechecks_ad(self, db, server):
        # A proof kept for hours (the extension) stops working once AD disables the person
        create(db)
        proof = auth.ad_verify(db, "maria", MARIA_PW, None, config())
        conn = Connection(server, user=SVC_DN, password=SVC_PW, client_strategy=MOCK_SYNC)
        conn.bind()
        conn.modify(MARIA_DN, {"memberOf": [(MODIFY_REPLACE, [])]})
        with pytest.raises(auth.ADProofExpired):
            auth.ad_unlock(db, proof, MASTER_PW, None, config(), max_age_seconds=12 * 3600)

    def test_unlock_rechecks_grishakey_disable(self, db):
        auth.register(db, "jon", "jon@gmail.com", LOCAL_PW)
        admin_session = auth.login(db, "jon@gmail.com", LOCAL_PW)
        user_id, _code = create(db)
        proof = auth.ad_verify(db, "maria", MARIA_PW, None, config())
        admin.disable_user(db, admin_session, user_id)
        with pytest.raises(auth.AccountDisabledError):
            auth.ad_unlock(db, proof, MASTER_PW, None, config())

    def test_disabled_in_grishakey(self, db):
        admin_id = auth.register(db, "jon", "jon@gmail.com", LOCAL_PW)
        admin_session = auth.login(db, "jon@gmail.com", LOCAL_PW)
        user_id, _code = create(db)
        admin.disable_user(db, admin_session, user_id)
        with pytest.raises(auth.AccountDisabledError):
            ad_login(db)
        assert admin_id != user_id

    def test_username_and_email_follow_ad(self, db, server):
        user_id, _code = create(db)
        conn = Connection(server, user=SVC_DN, password=SVC_PW, client_strategy=MOCK_SYNC)
        conn.bind()
        conn.modify(MARIA_DN, {"mail": [(MODIFY_REPLACE, ["maria.lopez@ex.com"])]})
        ad_login(db)
        assert auth.get_profile(db, user_id)["email"] == "maria.lopez@ex.com"

    def test_local_sign_in_refuses_ad_accounts(self, db):
        create(db)
        with pytest.raises(auth.InvalidCredentialsError):
            auth.login(db, "maria@ex.com", MASTER_PW)

    def test_local_accounts_work_with_ad_on_and_off(self, db):
        auth.register(db, "jon", "jon@gmail.com", LOCAL_PW)
        create(db)
        assert auth.login(db, "jon@gmail.com", LOCAL_PW).user_id
        # Local accounts can't use the domain path
        with pytest.raises(auth.InvalidCredentialsError):
            ad_login(db, login="jon@gmail.com", domain_password=LOCAL_PW, master_password=LOCAL_PW)

    def test_change_password_works_and_profile_edits_refused(self, db):
        user_id, _code = create(db)
        auth.change_password(db, user_id, MASTER_PW, "New-Master-Pass-43!")
        assert ad_login(db, master_password="New-Master-Pass-43!").user_id == user_id
        with pytest.raises(ValueError, match="domain"):
            auth.update_profile(db, user_id, "New-Master-Pass-43!", "someone", "someone@ex.com")
        assert auth.get_profile(db, user_id) == {"username": "maria", "email": "maria@ex.com"}

    def test_recovery_needs_the_domain_password(self, db):
        user_id, code = create(db)
        # Wrong domain password → refused
        with pytest.raises(auth.InvalidCredentialsError):
            auth.recover_account(db, "maria", code, "Reset-Master-44!", ad_config=config(),
                                 domain_password="Wrong-Domain-9!")
        # Without the domain password (the local path) → treated as unknown
        with pytest.raises(auth.InvalidCredentialsError):
            auth.recover_account(db, "maria@ex.com", code, "Reset-Master-44!")
        new_code = auth.recover_account(db, "maria", code, "Reset-Master-44!", ad_config=config(),
                                        domain_password=MARIA_PW)
        assert new_code != code
        assert ad_login(db, master_password="Reset-Master-44!").user_id == user_id

    def test_recovery_refused_when_removed_from_domain(self, db, server):
        _user_id, code = create(db)
        conn = Connection(server, user=SVC_DN, password=SVC_PW, client_strategy=MOCK_SYNC)
        conn.bind()
        conn.modify(MARIA_DN, {"memberOf": [(MODIFY_REPLACE, [])]})
        with pytest.raises(auth.InvalidCredentialsError):
            auth.recover_account(db, "maria", code, "Reset-Master-44!", ad_config=config(),
                                 domain_password=MARIA_PW)

    def test_no_audit_entry_contains_a_password(self, db, server):
        _user_id, code = create(db)
        with pytest.raises(auth.InvalidCredentialsError):
            ad_login(db, domain_password="Wrong-Domain-9!")
        with pytest.raises(auth.InvalidCredentialsError):
            ad_login(db, master_password="Wrong-Master-99!")
        with pytest.raises(ad.ADError):
            auth.ad_login(db, "maria", MARIA_PW, MASTER_PW, None, config(bind_password="wrong"))
        ad_login(db)
        new_code = auth.recover_account(db, "maria", code, "Reset-Master-44!", ad_config=config(),
                                        domain_password=MARIA_PW)
        rows = all_audit(db)
        assert rows
        for row in rows:
            text = repr(row)
            for secret in (MARIA_PW, MASTER_PW, "Wrong-Domain-9!", "Wrong-Master-99!", "Reset-Master-44!",
                           SVC_PW, code, new_code):
                assert secret not in text


# ========== api.py with AD ==========

class Test_AD_API:
    @pytest.fixture
    def client(self, db, tmp_path):
        db_path = tmp_path / "test.db"
        api.setup(db_path, config())
        test_app = FastAPI()
        test_app.include_router(api.router)
        yield TestClient(test_app)
        api.setup(db_path)

    def sign_in(self, client, **extra):
        body = {"email": "maria", "password": MASTER_PW, "domain_password": MARIA_PW}
        body.update(extra)
        return client.post("/api/v1/login", json=body)

    def test_auth_info_reports_ad(self, client):
        assert client.get("/api/v1/auth-info").json() == {"ad_enabled": True, "ad_display_name": "Organization"}

    def test_first_sign_in_must_be_on_the_website(self, client, db):
        response = self.sign_in(client)
        assert response.status_code == 409 and "website first" in response.json()["detail"]
        assert storage.count_users(db) == 0

    def test_signs_in_with_both_passwords(self, client, db):
        create(db)
        response = self.sign_in(client)
        assert response.status_code == 200 and response.json()["token"]

    def test_wrong_master_password_is_401(self, client, db):
        create(db)
        assert self.sign_in(client, password="Wrong-Master-99!").status_code == 401

    def test_without_domain_password_ad_accounts_are_refused(self, client, db):
        create(db)
        response = client.post("/api/v1/login", json={"email": "maria@ex.com", "password": MASTER_PW})
        assert response.status_code == 401

    def test_two_step_api(self, client, db):
        create(db)
        step1 = client.post("/api/v1/ad/verify", json={"username": "maria", "domain_password": MARIA_PW})
        assert step1.status_code == 200
        proof = step1.json()["proof"]
        assert step1.json()["username"] == "maria" and MARIA_PW not in step1.text

        wrong = client.post("/api/v1/ad/unlock", json={"proof": proof, "master_password": "Wrong-Master-99!"})
        assert wrong.status_code == 401
        # The remembered step 1 still works for the next try (and the next time the vault locks)
        for _ in range(2):
            step2 = client.post("/api/v1/ad/unlock", json={"proof": proof, "master_password": MASTER_PW})
            assert step2.status_code == 200 and step2.json()["token"]

        assert client.post("/api/v1/ad/forget", json={"proof": proof}).status_code == 200
        gone = client.post("/api/v1/ad/unlock", json={"proof": proof, "master_password": MASTER_PW})
        assert gone.status_code == 412

    def test_api_verify_wrong_password_and_setup(self, client, db):
        assert client.post("/api/v1/ad/verify", json={"username": "maria", "domain_password": "x"}).status_code == 401
        setup = client.post("/api/v1/ad/verify", json={"username": "maria", "domain_password": MARIA_PW})
        assert setup.status_code == 409 and "website first" in setup.json()["detail"]

    def test_api_unknown_proof_is_412(self, client):
        response = client.post("/api/v1/ad/unlock", json={"proof": "made-up", "master_password": MASTER_PW})
        assert response.status_code == 412

    def test_api_proof_stops_when_removed_from_group(self, client, db, server):
        create(db)
        proof = client.post("/api/v1/ad/verify", json={"username": "maria", "domain_password": MARIA_PW}).json()["proof"]
        conn = Connection(server, user=SVC_DN, password=SVC_PW, client_strategy=MOCK_SYNC)
        conn.bind()
        conn.modify(MARIA_DN, {"memberOf": [(MODIFY_REPLACE, [])]})
        response = client.post("/api/v1/ad/unlock", json={"proof": proof, "master_password": MASTER_PW})
        assert response.status_code == 412

    def test_domain_unreachable_is_503(self, db, tmp_path):
        api.setup(tmp_path / "test.db", config(bind_password="wrong"))
        test_app = FastAPI()
        test_app.include_router(api.router)
        try:
            response = TestClient(test_app).post(
                "/api/v1/login", json={"email": "maria", "password": MASTER_PW, "domain_password": MARIA_PW})
            assert response.status_code == 503
        finally:
            api.setup(tmp_path / "test.db")

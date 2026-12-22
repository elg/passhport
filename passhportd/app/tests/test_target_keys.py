# -*-coding:Utf-8 -*-
"""One SSH key per target: rotation against a fake server. ssh is replaced,
but the commands sent to the target are really run by a shell."""
import json
import os
import shutil
import subprocess

import pytest
from cryptography.hazmat.primitives import serialization

import config
from app.models_mod.target import Target
from app.models_mod.targetkey import Targetkey
from app.views_mod.target import keys

SH = shutil.which("sh")
pytestmark = pytest.mark.skipif(SH is None, reason="needs a shell")
real_run = subprocess.run
LOCAL = {"REMOTE_ADDR": "127.0.0.1"}


def public_of(path):
    with open(path, "rb") as f:
        return serialization.load_ssh_private_key(
            f.read(), None).public_key().public_bytes(
            serialization.Encoding.OpenSSH,
            serialization.PublicFormat.OpenSSH).decode()


class Server(object):
    """One home directory by login, reached by the fake ssh"""

    def __init__(self, path):
        self.path, self.calls, self.down = path, [], False
        self.refuse_new = self.wrong_key = False
        self.break_removal = False

    def file(self, login="root"):
        return self.path / login / ".ssh" / "authorized_keys"

    def set(self, text, login="root"):
        self.file(login).parent.mkdir(parents=True, exist_ok=True)
        self.file(login).write_text(text, newline="\n")

    def lines(self, login="root"):
        return self.file(login).read_text().splitlines()

    def run(self, args, input=b"", **kw):
        assert args[0] == "ssh" and "BatchMode=yes" in args
        command = args[-1]
        login = args[args.index("-l") + 1]
        self.calls.append(args)
        bad = subprocess.CompletedProcess(args, 255, b"", b"denied")
        if self.down:
            return bad
        text = self.file(login).read_text()
        used = None
        # without -i, ssh offers its default keys
        offered = [args[i + 1] for i, a in enumerate(args) if a == "-i"] or \
                  keys.bastion_keys()
        for path in offered:
            if public_of(path).split()[1] in text:
                used = path
                break
        if used is None:
            return bad
        if self.refuse_new and "echo PASSHPORT-OK'" in command and \
           "cat" not in command:
            return bad
        if self.break_removal and "grep -vF" in command:
            return bad
        blob = public_of(used).split()[1]
        env = dict(os.environ, HOME=str(self.path / login).replace("\\", "/"))
        p = real_run([SH, "-c", command], input=input, capture_output=True,
                     env=env)
        accepted = "SHA256:other" if self.wrong_key and "cat" not in command \
                   else keys.fingerprint(blob)
        return subprocess.CompletedProcess(
            args, p.returncode, p.stdout, ("debug1: Server accepts key: "
            + used + " ED25519 " + accepted + " explicit\r\n").encode())


@pytest.fixture
def bastion(tmp_path, monkeypatch):
    """Key of the bastion and rescue key; return the public ones"""
    ssh = tmp_path / "bastion"
    ssh.mkdir()
    private, public = keys.new_keypair()
    (ssh / "id_ed25519").write_bytes(private)
    (ssh / "id_ed25519.pub").write_text(public + " passhport@bastion\n")
    rescue = keys.new_keypair()[1]
    (ssh / "rescue.pub").write_text(rescue + " rescue\n")
    monkeypatch.setattr(keys, "ssh_dir", lambda: str(ssh))
    monkeypatch.setattr(config, "RESCUE_KEY_FILE", str(ssh / "rescue.pub"))
    monkeypatch.setattr(config, "TARGET_KEY_DIR", str(tmp_path / "keys"))
    monkeypatch.setattr(config, "TARGET_KEY_ROTATION", True)
    return public, rescue


@pytest.fixture
def server(tmp_path, monkeypatch, bastion):
    s = Server(tmp_path / "server")
    s.set("# admins\nssh-ed25519 AAAAadmin admin@pc\n" +
          bastion[0] + " passhport@bastion") # no line break at the end
    monkeypatch.setattr(keys.subprocess, "run", s.run)
    return s


def create(client, name="web", login="root", hostname="web.lan", **extra):
    data = {"name": name, "hostname": hostname, "targettype": "ssh",
            "login": login, "port": "22", "sshoptions": "", "comment": "",
            "changepwd": "", "sessiondur": "0"}
    data.update(extra)
    assert client.post("/target/create", data=data).status_code == 200


def rotate(client, name="web"):
    r = client.get("/target/rotatekey/" + name, environ_base=LOCAL)
    assert r.status_code == 200
    return r.data.decode()


def options(client, name="web", ip="127.0.0.1"):
    return client.get("/target/sshoptions/" + name,
                      environ_base={"REMOTE_ADDR": ip}).data.decode()


def show(client):
    return json.loads(client.get("/api/target/show/web").data)[0]


def active(name="web"):
    t = Target.query.filter_by(name=name).first()
    return Targetkey.query.filter_by(target_id=t.id, status="active").first()


def test_first_session(client, server, bastion):
    create(client)
    assert options(client) == "" # nothing changes before
    assert rotate(client) == "Key changed"
    lines = server.lines()
    assert lines[:2] == ["# admins", "ssh-ed25519 AAAAadmin admin@pc"]
    assert len(lines) == 4 and lines[2].startswith(active().publickey)
    assert lines[3].startswith(bastion[1]) # rescue key
    assert bastion[0] not in "\n".join(lines)
    # what the sessions use now
    paths = options(client).split()
    assert paths[0] == "-i" and public_of(paths[1]) == active().publickey


def test_next_sessions(client, server, bastion):
    create(client)
    seen = set()
    for _ in range(5):
        assert rotate(client) == "Key changed"
        seen.add(active().publickey)
        text = "\n".join(server.lines())
        assert active().publickey in text and text.count(bastion[1]) == 1
        assert len(server.lines()) == 4
    assert len(seen) == 5
    # the last ones are kept, for a target restored from a snapshot
    assert Targetkey.query.count() == 1 + keys.OLD_KEPT
    assert len([f for f in os.listdir(config.TARGET_KEY_DIR)
                if "." not in f]) == 1 + keys.OLD_KEPT


def test_target_restored_from_a_snapshot(client, server, bastion):
    create(client)
    rotate(client)
    snapshot = server.file().read_text()
    rotate(client)
    server.set(snapshot)
    assert rotate(client) == "Key changed"
    server.set(bastion[0] + "\n") # or installed again
    assert rotate(client) == "Key changed"
    assert bastion[0] not in "\n".join(server.lines())


def test_nothing_without_the_rescue_key(client, server):
    create(client)
    before = server.lines()
    os.remove(config.RESCUE_KEY_FILE)
    assert "no rescue key" in rotate(client)
    assert server.lines() == before and server.calls == []


def test_switched_off(client, server):
    create(client, changekey="False")
    create(client, "db", hostname="db.lan")
    assert rotate(client) == "Key unchanged"
    client.post("/api/targetkeys", data={"enabled": "False"})
    assert rotate(client, "db") == "Key unchanged"
    client.post("/api/targetkeys", data={"enabled": "True"})
    assert rotate(client, "db") == "Key changed"
    assert client.post("/api/targetkeys", data={"enabled": "x"}
                       ).status_code == 417
    create(client, "mail", login="$email")
    assert rotate(client, "mail") == "Key unchanged"


@pytest.mark.parametrize("problem, message", [
    ("refuse_new", "doesn't work"), ("wrong_key", "doesn't work"),
    ("down", "can't connect")])
def test_a_failure_changes_nothing(client, server, problem, message):
    create(client)
    rotate(client)
    for again in range(2):
        before, key = sorted(server.lines()), active().publickey
        setattr(server, problem, True)
        assert message in rotate(client)
        assert sorted(server.lines()) == before
        assert active().publickey == key
        assert Targetkey.query.filter_by(status="pending").count() == 0
        setattr(server, problem, False)
        state = show(client)["SSH key"]
        assert "its own" in state and message in state
        assert rotate(client) == "Key changed"
    assert "failed" not in show(client)[
        "SSH key"]


def test_old_key_removed_later(client, server, bastion):
    create(client)
    server.break_removal = True
    assert "can't be removed" in rotate(client)
    assert bastion[0] in "\n".join(server.lines())
    server.break_removal = False
    assert rotate(client) == "Key changed"
    assert bastion[0] not in "\n".join(server.lines())
    assert len(server.lines()) == 4


def test_restrictions_are_kept(client, server, bastion):
    create(client)
    prefix = 'from="192.0.2.1",environment="A=\'x y\'" '
    server.set(prefix + bastion[0] + " c\n")
    assert rotate(client) == "Key changed"
    assert [l.startswith(prefix) for l in server.lines()] == [True, True]


def test_managed_by_another_tool(client, server, bastion):
    create(client)
    server.set("# " + bastion[0] + "\n") # accepted, but not from this line
    assert "managed by another tool" in rotate(client)


def test_targets_sharing_an_account(client, server, bastion):
    """The key of the bastion stays while another target needs it"""
    create(client)
    create(client, "web-admin", hostname="WEB.lan")
    assert rotate(client) == "Key changed"
    assert bastion[0] in "\n".join(server.lines())
    assert rotate(client, "web-admin") == "Key changed"
    text = "\n".join(server.lines())
    assert bastion[0] not in text
    assert active().publickey in text and \
           active("web-admin").publickey in text


def test_root_needed_by_the_password_change(client, server, bastion):
    create(client)
    create(client, "bob", login="bob", changepwd="True")
    rotate(client)
    assert bastion[0] in "\n".join(server.lines())
    # and it can use the key of the root target
    bob = Target.query.filter_by(name="bob").first()
    assert public_of(keys.root_identity_options(bob)[1]) == \
           active().publickey


def test_only_on_the_bastion(client, server):
    create(client)
    rotate(client)
    assert client.get("/target/rotatekey/web", environ_base={
        "REMOTE_ADDR": "198.51.100.7"}).status_code == 403
    assert options(client, ip="198.51.100.7") == ""


def test_own_identity_of_the_admin_comes_after(client, server):
    create(client, sshoptions="-i /keys/special")
    assert keys.identity_options(Target.query.first()) == []
    t = Target.query.first()
    server.set(open(os.path.join(keys.ssh_dir(), "id_ed25519.pub")).read())
    # reached with the key of the admin: here the one of the bastion
    t.sshoptions = "-i " + os.path.join(keys.ssh_dir(), "id_ed25519"
                                        ).replace("\\", "/")
    assert rotate(client) == "Key changed"
    assert len([o for o in keys.identity_options(t) if o == "-i"]) == 1


def test_private_keys_are_never_shown(client, server):
    create(client)
    rotate(client)
    k = active()
    private = k.decryptkey().decode()
    assert "PRIVATE" in private and b"PRIVATE" not in k.privatekey
    middle = private.splitlines()[3]
    for url in ("/target/show/web", "/api/target/show/web",
                "/api/targetkeys", "/target/sshoptions/web"):
        assert middle not in client.get(url).data.decode()
    # the file is written again from the database
    path = options(client).split()[1]
    os.remove(path)
    assert public_of(options(client).split()[1]) == k.publickey


def test_state_and_deletion(client, server):
    create(client)
    create(client, "db", hostname="db.lan")
    rotate(client)
    d = client.get("/api/targetkeys").json
    assert d == {"enabled": True, "rescue": True, "targets": 2, "own": 1,
                 "shared": ["db"], "errors": []}
    client.get("/target/delete/web")
    assert Targetkey.query.count() == 0


def test_edit(client, server):
    create(client)
    data = dict.fromkeys(["new_name", "new_hostname", "new_targettype",
                          "new_login", "new_port", "new_sshoptions",
                          "new_comment", "new_changepwd"], "")
    client.post("/target/edit", data=dict(data, name="web",
                                          new_changekey="False"))
    assert not show(client)["Change key"] in (
        True, "True")
    client.post("/target/edit", data=dict(data, name="web")) # older client
    assert rotate(client) == "Key unchanged"

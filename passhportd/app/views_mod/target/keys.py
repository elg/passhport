# -*-coding:Utf-8 -*-
"""Dedicated SSH key of each target, changed at the end of the sessions.

The key of the bastion (~passhport/.ssh/id_*) only opens the new targets. At
the end of the first session PaSSHport adds a key for this target only, tests
a real connection with it, then removes the key of the bastion. The next
sessions replace the dedicated key the same way. A key is never removed
before the next one is tested.

The rescue key (tools/bin/passhport-rescue-key.sh) is added too: its private
part is not on the bastion. Without it nothing is changed on the targets: an
old backup of PaSSHport would not open them any more."""
import base64
import hashlib
import json
import os
import re
import shlex
import subprocess
from datetime import datetime, timedelta

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import \
     Ed25519PrivateKey
from flask import request

try:
    import fcntl
    import pwd
except ImportError: # Windows: tests only
    fcntl = pwd = None

import config
from app import app, db
from app.models_mod.target import Target
from app.models_mod.targetkey import Setting, Targetkey
from .. import utilities as utils

SETTING = "target_key_rotation"
OLD_KEPT = 2           # a target restored from a snapshot still opens
TIMEOUT = 30
OK = "PASSHPORT-OK"
FILE = '"$HOME/.ssh/authorized_keys"'
ACCEPTED = re.compile(r"Server accepts key: .*(SHA256:[A-Za-z0-9+/]+)")
KEY = re.compile(r"(?:^|\s)((?:sk-)?(?:ssh|ecdsa)-[A-Za-z0-9@.-]+)\s+"
                 r"([A-Za-z0-9+/]+={0,2})(?=\s|$)")
DEFAULT_KEYS = ("id_rsa", "id_ecdsa", "id_ed25519")


class RotationError(Exception):
    """The reason is shown to the admins"""


# Settings ####################################################################
def rotation_enabled():
    """Global setting: passhweb if it was changed there, else the file"""
    s = Setting.query.filter_by(name=SETTING).first()
    return s.value == "True" if s else config.TARGET_KEY_ROTATION


def rescue_key():
    """Return the public rescue key, None if there is none"""
    try:
        with open(config.RESCUE_KEY_FILE, encoding="utf8") as f:
            fields = f.read().split()
    except OSError:
        return None
    if len(fields) < 2 or not KEY.match(" ".join(fields[:2])):
        return None
    return " ".join(fields[:2])


def is_local():
    """The key files are written here: only for the scripts of this machine"""
    return request.remote_addr in ("127.0.0.1", "::1", "::ffff:127.0.0.1")


# Keys ########################################################################
def fingerprint(blob):
    """SHA256:... of the base64 part of a public key, like ssh -v"""
    return "SHA256:" + base64.b64encode(hashlib.sha256(
        base64.b64decode(blob)).digest()).decode().rstrip("=")


def new_keypair():
    """Return (private key in OpenSSH format, "ssh-ed25519 AAAA...")"""
    key = Ed25519PrivateKey.generate()
    return key.private_bytes(serialization.Encoding.PEM,
                             serialization.PrivateFormat.OpenSSH,
                             serialization.NoEncryption()), \
           key.public_key().public_bytes(
                             serialization.Encoding.OpenSSH,
                             serialization.PublicFormat.OpenSSH).decode()


def ssh_dir():
    # Not $HOME: it may be the one of root under Apache
    return os.path.join(pwd.getpwuid(os.getuid()).pw_dir, ".ssh")


def bastion_keys():
    """Private keys of the bastion ssh uses by default"""
    return [path for path in (os.path.join(ssh_dir(), name)
                              for name in DEFAULT_KEYS)
            if os.path.isfile(path)]


def bastion_blobs():
    """Base64 part of the public keys of the bastion"""
    blobs = []
    for path in bastion_keys():
        try:
            with open(path + ".pub", encoding="utf8") as f:
                blobs.append(f.read().split()[1])
        except (OSError, IndexError):
            pass
    return blobs


def target_keys(t):
    """Keys of this target: the active one, a pending one, the last ones"""
    order = {"active": 0, "pending": 1, "old": 2}
    keys = Targetkey.query.filter_by(target_id=t.id).order_by(
        Targetkey.id.desc()).all()
    return sorted(keys, key=lambda k: order.get(k.status, 3))


def key_file(k):
    """Return the file of this key for ssh, written if needed"""
    path = os.path.join(config.TARGET_KEY_DIR, str(k.id))
    if not os.path.isfile(path):
        os.makedirs(config.TARGET_KEY_DIR, mode=0o700, exist_ok=True)
        tmp = path + "." + str(os.getpid())
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(k.decryptkey())
        os.replace(tmp, path)
    return path


def remove_file(key_id):
    try:
        os.remove(os.path.join(config.TARGET_KEY_DIR, str(key_id)))
    except OSError:
        pass


def identity_options(t):
    """ssh options to open this target with its own keys, [] if it has none:
       nothing changes for it. The key of the bastion stays the last choice
       (target installed again, authorized_keys written by another tool)."""
    keys = target_keys(t)[:3]
    if not keys:
        return []
    paths = [key_file(k) for k in keys]
    if not re.search(r"(^|\s)-(i|o\s*IdentityFile)", t.sshoptions or ""):
        # ssh forgets its default keys as soon as -i is given
        paths = paths + bastion_keys()
    return [arg for path in paths for arg in ("-i", path)]


def root_identity_options(t):
    """Same options for root on this server (password change)"""
    if t.show_login() == "root":
        return identity_options(t)
    for other in same_server(t):
        if other.show_login() == "root":
            return identity_options(other)
    return []


def same_server(t):
    return [o for o in Target.query.filter(
                Target.id != t.id,
                db.func.lower(Target.hostname) == t.hostname.lower()).all()
            if o.show_targettype() == "ssh"]


def bastion_key_needed(t):
    """True if something else needs the key of the bastion in the same
       authorized_keys: another target without its own key yet, or the
       password change of another login, done as root"""
    for other in same_server(t):
        if other.show_login() == t.show_login() and not \
           Targetkey.query.filter_by(target_id=other.id,
                                     status="active").first():
            return True
        if t.show_login() == "root" and other.show_login() != "root" and \
           other.show_changepwd():
            return True
    return False


# Connections #################################################################
def run(t, identities, command, stdin=""):
    """Run a command on the target, on a new connection. Return (what it
       wrote after OK or None, fingerprint of the key which was accepted)"""
    args = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
            "-o", "ControlMaster=no", "-o", "ControlPath=none"] + \
           identities + shlex.split(t.sshoptions or "") + \
           ["-v", "-p", str(t.show_port()), "-l", t.show_login(), "--",
            t.hostname, "sh -c " + shlex.quote(command)]
    try:
        p = subprocess.run(args, input=stdin.encode(), capture_output=True,
                           timeout=TIMEOUT)
    except (OSError, subprocess.TimeoutExpired):
        return None, None
    accepted = ACCEPTED.findall(p.stderr.decode("utf-8", "replace"))
    out = p.stdout.decode("utf-8", "surrogateescape")
    if p.returncode != 0 or OK + "\n" not in out:
        return None, accepted[-1] if accepted else None
    return out.split(OK + "\n", 1)[1], accepted[-1] if accepted else None


def remove_command(blobs, needed):
    """Remove the lines of these keys, if the line of needed stays"""
    new = FILE[:-1] + '.passhport"'
    return ("cp -p {f} {n} && {{ grep -vF {b} {f} > {n}; "
            "grep -qF {k} {n} && mv -f {n} {f} && echo {ok} || "
            "{{ rm -f {n}; exit 1; }}; }}").format(
            f=FILE, n=new, ok=OK, k=shlex.quote(needed),
            b=" ".join("-e " + shlex.quote(b) for b in blobs))


def rotate(t):
    """Give a new key to this target. Raise RotationError if it is not possible:
       the keys which worked before still work."""
    current = identity_options(t)

    # 1. The key we use must be in the usual file
    content, used = run(t, current, "[ -f {0} ] && [ ! -L {0} ] && "
                        "[ -w {0} ] && echo {1} && cat {0}".format(FILE, OK))
    if used is None:
        raise RotationError("can't connect with an SSH key")
    if content is None:
        raise RotationError("~/.ssh/authorized_keys can't be changed")
    lines = {}
    for line in content.splitlines():
        found = KEY.search(line)
        if found and not line.lstrip().startswith("#"):
            try:
                lines[fingerprint(found.group(2))] = (line, found)
            except ValueError:
                pass
    if used not in lines:
        raise RotationError("the key is not in ~/.ssh/authorized_keys (managed " +
                        "by another tool?)")
    line, found = lines[used]
    # Same restrictions (from=...) as the key it replaces
    restrictions = line[:found.start(1)]
    used_blob = found.group(2)

    # 2. Add the new key, and the rescue key once
    rescue = rescue_key()
    private, public = new_keypair()
    new = Targetkey(t.id, private, public)
    db.session.add(new)
    db.session.commit() # known even if we are stopped here
    blob = public.split()[1]
    added = restrictions + public + " passhport-" + \
            new.created_at.strftime("%Y%m%d") + "\n"
    if rescue.split()[1] not in content:
        added = added + restrictions + rescue + " passhport-rescue\n"
    done, _ = run(t, current, '[ -z "$(tail -c 1 {0})" ] || echo >> {0}; '
                  "cat >> {0} && echo {1}".format(FILE, OK), added)

    # 3. A real connection with this key
    tested = None
    if done is not None:
        tested, accepted = run(t, ["-i", key_file(new)], "echo " + OK)
        if accepted != fingerprint(blob):
            tested = None
    if tested is None:
        if done is not None:
            run(t, current, remove_command([blob], used_blob))
        remove_file(new.id)
        db.session.delete(new)
        db.session.commit()
        raise RotationError("the new key doesn't work, the old one is kept")

    # 4. It becomes the key of the target, then the others are removed
    olds = [k for k in target_keys(t) if k.id != new.id]
    for k in olds:
        k.status = "old"
    new.status = "active"
    db.session.commit()
    own = [k.publickey.split()[1] for k in olds]
    gone = [b for b in own if b in content]
    if not bastion_key_needed(t):
        gone = gone + [b for b in set([used_blob] + bastion_blobs())
                       if b in content and b not in own and
                       b != rescue.split()[1]]
    for k in sorted(olds, key=lambda k: -k.id)[OLD_KEPT:]:
        remove_file(k.id)
        db.session.delete(k)
    db.session.commit()
    if gone and run(t, ["-i", key_file(new)],
                    remove_command(gone, blob))[0] is None:
        raise RotationError("the new key works, but the old one can't be removed")


def rotate_if_needed(t):
    """End of a session. Return what was done, as text."""
    if t.show_targettype() != "ssh" or not t.show_changekey() or \
       "$" in t.show_login() or not rotation_enabled():
        return "Key unchanged"
    if rescue_key() is None:
        return "Key unchanged: no rescue key"

    os.makedirs(config.TARGET_KEY_DIR, mode=0o700, exist_ok=True)
    with open(os.path.join(config.TARGET_KEY_DIR, str(t.id) + ".lock"),
              "a") as lock:
        if fcntl:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                return "Key unchanged: already in progress"
        # On another node sharing the database
        if Targetkey.query.filter(
                Targetkey.target_id == t.id, Targetkey.status == "pending",
                Targetkey.created_at > datetime.now() -
                timedelta(minutes=5)).first():
            return "Key unchanged: already in progress"
        name = t.show_name()
        try:
            rotate(t)
            t.keyerror = ""
            message = "Key changed"
            app.logger.warning("TARGETKEY changed target=" + name)
        except RotationError as e:
            t.keyerror = str(e)
            message = "Key unchanged: " + str(e)
            app.logger.error("TARGETKEY error target=" + name + " " + str(e))
        res = utils.db_commit()
        return message if res is True else "Key: database error"


# API #########################################################################
@app.route("/target/rotatekey/<name>")
def target_rotatekey(name):
    """Called at the end of the sessions, on the bastion only"""
    if not is_local():
        return utils.response("ERROR: on the bastion only", 403)
    t = Target.query.filter_by(name=name).first()
    if t is None:
        return utils.response('ERROR: No target with the name "' + name +
                              '" in the database.', 417)
    return utils.response(rotate_if_needed(t), 200)


@app.route("/api/targetkeys", methods=["GET", "POST"])
def api_targetkeys():
    """State of the rotation for the admins. POST enabled=True|False"""
    if request.method == "POST":
        value = request.form.get("enabled", "")
        if value not in ("True", "False"):
            return utils.response("ERROR: enabled must be True or False", 417)
        Setting.query.filter_by(name=SETTING).delete()
        db.session.add(Setting(name=SETTING, value=value))
        res = utils.db_commit()
        if res is not True:
            return res
        app.logger.warning("TARGETKEY rotation enabled=" + value)
    targets = [t for t in Target.query.order_by(Target.name).all()
               if t.show_targettype() == "ssh"]
    own = set(k.target_id for k in Targetkey.query.filter_by(
              status="active").all())
    return json.dumps({
        "enabled": rotation_enabled(), "rescue": rescue_key() is not None,
        "targets": len(targets),
        "own": len([t for t in targets if t.id in own]),
        "shared": [t.name for t in targets if t.id not in own],
        "errors": [[t.name, t.keyerror] for t in targets if t.keyerror]}), \
        200, {"content-type": "application/json"}

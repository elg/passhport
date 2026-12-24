PaSSHport
=========
[![Documentation Status](https://readthedocs.org/projects/passhport/badge/?version=latest)](http://docs.passhport.org/en/latest/?badge=latest)

**An SSH bastion that answers one question: who can reach which server, and what did they do there?**

Your main sysadmin leaves the company. Are you sure all their SSH accesses are revoked? What about
the interns, the consultants, the contractor who came for two weeks? With SSH keys copied on
every server, nobody really knows.

PaSSHport is a single gateway in front of your servers, switches and appliances. Users connect
through it with their usual `ssh`, you give and revoke the accesses in one place, and every
session is recorded.

![Dashboard of the web interface](docs/images/passhweb-dashboard.png)

For the users, it stays simple SSH:

```
$ ssh passhport@bastion
Welcome alice@example.com.
Here is the list of servers you can access:
1  root@web01            web01.example.com   Front web
2  postgres@db-primary   db1.example.com     PostgreSQL primary
Type the number, name or hostname of the server you want to connect to:
```

Features
--------

**Control the accesses**

- Users and targets, alone or in groups: revoke somebody once, everywhere.
- Accesses with an end date: the open session ends too.
- Every session is recorded, with the history per user and per target.
- Dashboard: activity, first connections, accesses about to end, unused accounts, superadmins.

**Protect the logins**

- Second factor for each user: a code from their phone or a security key (YubiKey, Windows
  Hello...). The users enroll by themselves.
- Second factor for the web interface too.
- One SSH key per target, replaced every month: a stolen key opens one server, not all of them.

**Easy for the users**

- `ssh`, `scp`, `sftp`, `sshfs`, `rsync` and direct commands go through the bastion.
- `ssh passhport@bastion ssh-config` gives their SSH configuration: then `ssh root_web01` goes
  straight to `root@web01`.
- Guides in the web interface, with commands ready to copy for Windows, Linux and macOS.

**Easy for the admins**

- Command line (`passhport-admin`), web interface (`passhweb`) or REST API with short-lived tokens.
- One command to update: it makes a backup, then asks before enabling anything new.

| Accesses and SSH key of a target | Guides for the users |
|---|---|
| ![Page of a target](docs/images/passhweb-target.png) | ![Guides](docs/images/passhweb-guides.png) |

What makes it different
-----------------------

- **No agent on the targets, no software for the users**: SSH on both sides is enough.
- **Works on its own**: no directory needed (LDAP is optional, for the web interface).
- **Easy to audit**: all the users log in as one Unix account, `passhport`. Their SSH key tells who
  they are, and port, agent and X11 forwarding are forbidden.
- **Open source** (AGPL v3), built on OpenSSH, Python, Flask, Apache, and PostgreSQL or SQLite.

Install
-------

You need a fresh **Debian 13**, with curl. As root:

```
bash <(curl -s https://raw.githubusercontent.com/librit/passhport/master/tools/install/install_debian_13.sh)
```

It takes a few minutes, then asks for:

1. **your administrator account**: a name, your SSH public key, and a password for the web interface;
2. **the rescue key**: shown once, to save offline. It opens your targets if the bastion is lost.

You can now open `https://<bastion>/`, or connect with `ssh passhport@<bastion>`.

### Add a server and a user

On the bastion, as the `passhport` user (`su - passhport`), or in the web interface:

```
passhport-admin target create root@web01 web01.example.com
passhport-admin user create alice@example.com "ssh-ed25519 AAAA... alice@laptop"
passhport-admin target adduser alice@example.com root@web01
```

Add the public key of the bastion (`/home/passhport/.ssh/id_ed25519.pub`) to
`~/.ssh/authorized_keys` on the server. Alice can connect:

```
ssh passhport@bastion                  # menu with her servers
ssh -t passhport@bastion root@web01    # straight to the server
```

At her first connection, Alice chooses her second factor. For an account used by a script, add
`--mfa=none` to `user create`.

### Requirements

- **Bastion**: Debian 13. A bastion already on Debian 12 can still be updated.
- **Users**: any OpenSSH client. 8.2 or later for the security keys (8.9 on Windows).
- **Targets**: any SSH server.

### Go further

- [Getting started](docs/getting-started.rst),
  [manual installation](docs/installation-and-configuration/installation-on-debian.rst)
- [PostgreSQL](docs/installation-and-configuration/use-postgresql-as-backend.rst) (SQLite by default),
  [Apache](docs/installation-and-configuration/apache-wsgi-for-production.rst),
  [certificate renewal](docs/installation-and-configuration/renew-certificate.rst)
- **Docker**: `docker build -t passhport .`
- **Several bastions**: one shared PostgreSQL database, the same configuration and key files, and a
  different `NODE_NAME` on each one (see [upgrade](docs/installation-and-configuration/upgrade.rst)).

Documentation
-------------

Full documentation: **https://docs.passhport.org** (sources in [`docs/`](docs/)).

- [Introduction](docs/introduction.rst) and [getting started](docs/getting-started.rst)
- [passhport-admin reference](docs/passhport-admin/index.rst)
- Users: [connect](docs/user-side-usage/connect_to_passhport.rst),
  [scp, sftp, rsync](docs/user-side-usage/scp.rst), [second factor](docs/user-side-usage/mfa.rst)
- Admins: [multi-factor authentication](docs/installation-and-configuration/mfa.rst),
  [one SSH key per target](docs/installation-and-configuration/target-keys.rst),
  [remote administration with API tokens](docs/installation-and-configuration/api-remote-access.rst),
  [transparent connections (`PASSHPORT_TARGET`)](docs/installation-and-configuration/make-passhport-more-transparent-for-user.rst)

Update
------

One command, as root. It makes a backup, updates, asks about each new feature, and tells you what
is left to do and how to go back:

```
bash /home/passhport/passhport/tools/bin/update-passhport.sh
```

From 3.0.x, get the new update script once (the 3.0 one doesn't know the new steps):

```
su passhport -c "git -C /home/passhport/passhport fetch --tags origin"
su passhport -c "git -C /home/passhport/passhport show origin/master:tools/bin/update-passhport.sh" > /tmp/update-passhport.sh
bash /tmp/update-passhport.sh -r master
```

Read the **[upgrade guide](docs/installation-and-configuration/upgrade.rst)** first (breaking
changes, older versions, backup and restore) and the **[changelog](CHANGELOG.md)**.

License and contributing
------------------------

PaSSHport is free software, released under the [GNU Affero General Public License v3](LICENSE),
by LibrIT and its contributors.

Bug reports and feature requests: [GitHub issues](https://github.com/LibrIT/passhport/issues)
(templates provided). Contributions are welcome as pull requests on
[LibrIT/passhport](https://github.com/LibrIT/passhport); run the tests of the parts you change
(`python -m pytest` in `passhportd`, `passhport`, `passhweb` and `passhport-admin`).

Since 2026, PaSSHport is co-developed with AI.

Website: http://www.passhport.org

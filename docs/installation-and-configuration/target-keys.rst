One SSH key per target
======================

After the installation, the key of the bastion (``/home/passhport/.ssh/id_ed25519``) opens every target.
PaSSHport can give each target its own key, and replace it at the end of the sessions: a stolen key opens
one server only, and not for long.

How it works
------------

You still put the public key of the bastion on a new target. Then, at the end of each interactive session,
PaSSHport:

1. adds a new key, used for this target only;
2. opens a real connection with it;
3. removes the previous key: the first time, the one of the bastion.

If a step fails, the previous key stays and works. The reason is shown on the page of the target. The keys
are stored in the database, encrypted like the target passwords.

The rescue key: do this first
-----------------------------

As the keys change, a backup of PaSSHport is quickly out of date: restored, it doesn't open the targets used
since. A **rescue key** stays on every target for this day. Nothing is changed on the targets before it
exists. The update and the installation offer to create it, or as root:

.. code-block:: none

    /home/passhport/passhport/tools/bin/passhport-rescue-key.sh

Its private part is shown **once** and is not kept on the bastion. **Save it offline** (password manager,
safe): it opens all the targets, without PaSSHport.

To use it, connect to the target and give the key of the bastion back. PaSSHport uses it by itself, and
replaces it at the end of the next session:

.. code-block:: none

    ssh -i rescue_key root@target
    echo "<content of /home/passhport/.ssh/id_ed25519.pub of the bastion>" >> ~/.ssh/authorized_keys

Settings
--------

* **For all the targets:** page *Administration* of passhweb, or ``TARGET_KEY_ROTATION`` in the
  ``[TARGETKEYS]`` section of ``passhportd.ini`` (default: ``True``). Switched off, the targets keep the key
  they have.
* **For one target:** *Change the SSH key after every session* on its page, or
  ``passhport-admin target edit <name> --newchangekey=no``.

Good to know
------------

* **Ansible, Puppet...** If a tool writes ``authorized_keys``, it puts the key of the bastion back:
  PaSSHport uses it and replaces it again. Switch the option off for these targets if you want
  the tool to decide.
* **Network devices** without a usual ``~/.ssh/authorized_keys`` keep the key of the bastion.
* **scp, rsync and direct commands** use the key of the target, but don't change it.
* **Restrictions** of the replaced line (``from="..."``) are copied, on the rescue key too.
* **Same account, several targets:** the key of the bastion stays until each of them has its own key.
  PaSSHport compares the host names: use the same one for the same server.
* **Another program uses the key of the bastion** on a target? Switch the option off for this target.
* **Several nodes:** they must share the database and the SALT. Copy ``/home/passhport/.ssh/rescue.pub`` to
  the other nodes.

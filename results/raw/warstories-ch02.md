# War stories, chapter 2

## A MAC error on a packet with no MAC

Dhruv's packet (conch client --no-padding, 161 bytes, padding 0) made the lab
sshd (OpenSSH 10.5p1) close the connection 1 ms later without sending a
byte. Its log (results/raw/ch02-sshd-nopadding.txt):

    padding error: need 153 block 8 mod 1 [preauth]
    ssh_dispatch_run_fatal: ... message authentication code incorrect [preauth]

There is no MAC before the first key exchange, so the second line names the
wrong thing; the first line is the cause: 161 = 20 × 8 + 1, and
4 + 157 - 8 = 153 = 19 × 8 + 1. A probe with 3 bytes of padding (164 bytes)
gave "need 156 block 8 mod 4" and the same second line. A client that only
reads its own side sees a connection closed with 0 bytes and no DISCONNECT.

## An empty MAC menu is accepted

conch offers only chacha20-poly1305@openssh.com and sends both MAC lists
empty. OpenSSH 10.5p1 accepted it (sshd log: "MAC: <implicit>"), as
PROTOCOL.chacha20poly1305 (tag V_9_9) says the MAC lists are ignored for that
cipher. Probed with a Python KEXINIT before conch's code existed.

## The tap and the lab's known_hosts

OpenSSH's ssh through the tap on port 2230 looks up "[127.0.0.1]:2230" in
the lab's known_hosts, which lists the server's keys for port 2222 only, and
StrictHostKeyChecking is yes. -o HostKeyAlias='[127.0.0.1]:2222' makes it
check the server's key under the lab's real entry (README step 4), without
turning the check off.

## No cipher in common: no DISCONNECT either

A probe KEXINIT offering only aes256-cbc: the lab sshd logged "Unable to
negotiate with 127.0.0.1 port ...: no matching cipher found. Their offer:
aes256-cbc" and closed the connection without a DISCONNECT message. Not
used in the chapter.

# Tools

This directory contains various tools to use with cbridge.

## C language programs
- finger.c - a client for the NAME protocol (note: not the FINGER protocol, see below). Try ```finger @up``` etc.
- hostat.c - a client for the STATUS protocol. Try ```hostat -1``` or ```hostat -1 time``` etc.

## Servers
Written in Python using the NCP "API" of cbridge:
- domain.py - a server for the DOMAIN protocol (i.e. the DNS system).
- fingerd.py - a server for the FINGER protocol (originally used on Lisp Machines, intended for single-user machines).
- hostabd.py - a server for the HOSTAB protocol ("host tables").
- loadd.py - a server for the LOAD protocol (mainly for timesharing machines).
- minid.py - a server for the MINI file transfer protocol (not well tested).
- named.py - a server for the NAME protocol (used by finger.c, or :NAME or :F in ITS)
- nic-hostname-server.py - a server for the NIC Hostname protocol ([RFC 953](https://datatracker.ietf.org/doc/html/rfc953)), using the HOSTNAME contact (or TCP port 101), see [documentation](../doc/HOSTNAME.md).

## Clients
Written in Python using the NCP "API" of cbridge:
- echotest.py - a client for the ECHO and BABEL protocols, for testing/debugging purposes.
- evactest.py - a client for the EVACUATE protocol (a very simple file transfer protocol)
- file.py - a client for the FILE protocol (a nontrivial file transfer protocol). This is a gross hack.
- finger.py - a client for the NAME protocol (no, not the FINGER protocol...)
- hostab.py - a client for the HOSTAB protocol ("host table").
- spy.py - a client for the SPY protocol (which shows the screen of a Lisp Machine that allows it).
- telnet.py - a client for the TELNET protocol (not SUPDUP, yet). Supports Telnet subnegotiation for [Terminal Window Size](https://datatracker.ietf.org/doc/html/rfc1073), [Terminal Type](https://datatracker.ietf.org/doc/html/rfc1091), and [location](https://datatracker.ietf.org/doc/html/rfc779), and can also be used for TCP connections.
- qsend.py - a client for the SEND protocol (see also converse.py, below)
- bhostat.py - a program which can use broadcast packets to quickly get information about the hosts on Chaosnet.
- bhostat_html.py - similar but generates HTML output, see also [the web folder](web) for example usage.

## Applications
Which are sometimes both clients and servers:
- converse.py - a [Converse](../doc/CONVERSE.md) program using PyQt6, inspired by Converse on LISPM. Contains a FINGER server. Has additional requirements, see [Converse doc](../doc/CONVERSE.md).

## Libraries
The Python servers and clients use support libraries:
- chaosnet.py - basic Chaosnet access. See the e.g. classes PacketConn, StreamConn, BroadcastConn, and Simple for "simple" protocols. It also has some DNS support functions.
- watcher.py - a PyQt6 library for running persistent background threads, including a class for watching the online status of users on hosts.
- dnspython - library for low-level DNS, see [documentation](https://dnspython.readthedocs.io/en/latest/). Install by e.g. `pip3 install dnspython`.
- casefoldset.py - a simple implementation of a casefold set.

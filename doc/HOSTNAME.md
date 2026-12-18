# The HOSTNAME server
`nic-hostname-server.py` is an implementation of the NIC Hostname Server Protocol, see [RFC 953](https://datatracker.ietf.org/doc/html/rfc953), using Chaosnet DNS data, adding any non-private IP addresses.

The program can generate host tables for use in Chaosnet-aware systems such as TOPS-20, LISPM, 4.1BSD, etc.

It can run as a server for the Chaosnet contact name `HOSTNAME`, or for TCP port 101, or interactively with command-line arguments.

## Motivation
While some systems such as LISPM or TOPS-20 can use DNS directly (with more or less work), and others (e.g. LISPM) can easily use the [HOSTAB protocol](https://chaosnet.net/amber.html#Host-Table) and [its server](../tools/hostabd.py) (cf. the LISPM `:CHAOS-HOST-TABLE-SERVER-HOSTS` site option), some systems will have a much easier time using old-fashioned host tables that contain all relevant hosts.

## Formats

The host tables are generated based on the Chaosnet DNS data available from the nameservers at `DNS.Chaosnet.NET`. 
They include globally unique shortnames (without domains) as aliases, and any non-private IPv4 addresses.

There are two formats for the tables:
1. Extended [RFC952](https://datatracker.ietf.org/doc/html/rfc952), with additional Chaosnet address records, often referred to as "HOSTS3" format. This format is used by e.g. [ITS](https://github.com/PDP-10/its), [TOPS-20](https://github.com/bictorv/tops20-chaos) and [Multics](https://dps8m.gitlab.io/dps8m/).

   In this format no NETWORK, DOMAIN, or GATEWAY entries are included, since they are useless, depend on local context, or hard to generate. Also, no well-known-services list is included (so the last field is always empty, see `::` below).

   The syntax is as follows:

   `HOST :` *ADDR*, *ALTERNATE-ADDRs* (if any) `:` *HOSTNAME*, *NICKNAMEs* (if any) `:` *CPUTYPE* `:` *OPSYS* `::`

   where *ADDR* is either an IPv4 address or `CHAOS` *NNNN* where *NNNN* is an octal number, and *ALTERNATE-ADDRs* is a comma-separated list of such addresses.

2. LISPM/[RFC608](https://datatracker.ietf.org/doc/html/rfc608) format, with NET entries, often referred to as "HOSTS2" format. This format is used e.g. by [CADR/usim](https://tumbleweed.nu/lm-3/), [LambdaDelta](https://github.com/dseagrav/ld), and [4.1BSD](https://github.com/Chaosnet/Chaosnet-for-4.1BSD) systems.

   The syntax is as follows:

   `NET` *netnum* `,` *netname*

   `HOST` *primaryname* `,` *addrs* `, USER,` *CPUTYPE* `,` *OPSYS* [`,` *nicknames* (if any)]

   where *netnum* is a **decimal** Chaosnet subnet number, *addrs* is either a single address of the form `INTERNET` *ip* or `CHAOS` *NNNN*, or a comma-separated list of such addresses within square brackets `[` and `]`, and *nicknames* is a comma-separated list of nicknames (if any) within square brackets. (`USER` is a "status field" which is rarely used, see RFC 608.)
   
The first format is retrieved using the `ALL` command, and the second using the `ALL-LISPM` command (which is an extension of RFC 953).

Lines starting with a semicolon `;` are comments for humans to read.

While RFC 953 includes commands for retrieving host tables without domain names (e.g. `ALL-OLD`), and this implementation supports that, **note** that the names in such tables may not be globally unique, so *avoid* using them if you can. The domains were invented for a reason, after all.


## Usage

Connect to a running server, and (within a short time) send a command. NIC.Chaosnet.NET runs servers for both TCP (port 101) and Chaosnet.

Under some typical Linux/BSD/macOS system, you can retrieve the host table over TCP using e.g.

	echo all | nc nic.chaosnet.net 101

Replace `all` with `help` to get a list of commands.

You can also retrieve the host table over Chaosnet. Here, you can either connect to the `HOSTNAME` contact and then send a command (such as "all"), or supply it directly in the RFC.

 A simplistic approach on a system running `cbridge` could be

	nc -U /tmp/chaos_stream
	rfc nic.chaosnet.net hostname all

On a LISPM, you can easily define a function to retrieve the host table, e.g. (untested, but "should work"):

	(defun retrieve-host-table (&optional (from-host "nic.chaosnet.net") (output-stream t) (command "all-lispm"))
	  (with-open-stream (s (open-stream host (string-append "HOSTNAME " command) :error nil))
	    (stream-copy-until-eof s output-stream)))
		
For the simple uses above, you get the host table prefixed by a `BEGIN:` line and suffixed by an `END:` line, which you will want to remove of course.

On TOPS-20, you can use the IPHOST program to retrieve the host table. See also [TOPS-20 Chaosnet documentation](https://github.com/bictorv/tops20-chaos#systemhoststxt).

	@enable
	$iphost
	IPHOST>retrIEVE hOST (TABLE FROM) nic.chaosnet.net (ON PORT) 101 (INTO FILE) nic-hosts.txt
	
	 [ Opening TCP connection ] [OK]
	 [ Receiving TCP data .. ] [OK]
	 [ Closing TCP connection ] [OK]
	
	IPHOST>

(The IPHOST program strips the BEGIN: and END: lines.)

## Interactive use

In interactive use, no server is contacted (except DNS servers). Supply a command as an argument to the program, e.g.

	python3 ./nic-hostname-server.py help

Try `--help` for more program options.

## Installation

You only need the program if you want to run the program interactively or run your own server.

You need to install the `dnspython` library, e.g. by `apt install python3-dnspython` or `pip3 install dnspython`.

To run a server on your cbridge node, edit `cbridge-services.conf` and restart cbridge.

To run a server on TCP, you may find [this service script](../support/nic-hostname-server.service) useful.

#!/usr/bin/env python3
#
# Copyright © 2026 Björn Victor (bjorn@victor.se)
# Implementation of the NIC Hostname Server Protocol, see RFC 953,
# using Chaosnet DNS data, adding any non-private IP addresses.
# Can run as a server on Chaosnet or TCP.

#    Licensed under the Apache License, Version 2.0 (the "License");
#    you may not use this file except in compliance with the License.
#    You may obtain a copy of the License at
#
#        http://www.apache.org/licenses/LICENSE-2.0
#
#    Unless required by applicable law or agreed to in writing, software
#    distributed under the License is distributed on an "AS IS" BASIS,
#    WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#    See the License for the specific language governing permissions and
#    limitations under the License.

# Implemented
# - VERSION - based on DNS zone serials
# - HNAME, HADDR (but no shortnames or aliases)
# - ALL gives all hosts in Chaos DNS, including any IP addresses, and unique shortnames
# - ALL-OLD same without domain ending
# - ALL-LISPM [extension!] all hosts in LISPM/4.1BSD/RFC608 format, including NET entries
# - ALL-LISPM-OLD [extension!] same without domain ending
# - DOMAINS - both useless and makes TOPS-20 barf, but still
# but not
# - ALL-INGWAY - gateways are always local
#
# Note that neither ALL nor ALL-OLD include NET, GATEWAY or DOMAIN entries.
# Note that HNAME and HADDR responses lack aliases which may appear in ALL/ALL-OLD responses.

# TODO:
# - fix -OLD format to handle the non-unique short names somehow?
# - maybe fix HNAME/HADDR to include all aliases etc, but it would be expensive. Quicker to grep the cached table?

import sys, socket, threading, re, time, ipaddress, functools, os
# dnspython
import dns.resolver, dns.zone
# cbridge/tools
from chaosnet import StreamConn, ChaosError, set_dns_resolver_address, dns_resolver_address, dns_resolver_name, DNSRecord
from TCPconn import TCPconn
from casefoldset import CasefoldSet

debug = False
# This is our Chaosnet address domain
chaos_address_domain = "CH-ADDR.NET."
# Cache tables here
cache_directory = "/tmp/"
cache_time = 15*60              # Cache it for 15 minutes - or more?
# Timeout for receiving command from remote
command_timeout = 5             # seconds

def nic_server_response(conn, cmd, args=[], chaos_p=False, timeout=2):
    if isinstance(conn, StreamConn) or chaos_p:
        eol = b"\215"           # On Chaosnet, use LISPM Newline
        tab = b"\211"           # and Tab
    else:
        eol = b"\r\n"           # Else use standard Internet CRLF
        tab = "\t"              # and tab
    resp = ["ERR : ILLCOM : Command not recognized :"]
    if cmd == "HELP":
        resp = ["NIC Internet Hostname Server (RFC 953)",
                "Keyword\tResponse",
                "HELP"+tab+"This information",
                "VERSION"+tab+"\"VERSION: <string>\"",
                "HNAME <hostname>",
                tab+"One or more matching host table entries",
                "HADDR <hostaddr>",
                tab+"One or more matching host table entries",
                "ALL"+tab+"The entire host table",
                "ALL-OLD",
                tab+"The entire host table without domain style names",
                "ALL-LISPM",
                tab+"The entire host table in LISPM/RFC608 format",
                "ALL-LISPM-OLD",
                tab+"The entire host table in LISPM/RFC608 format without domain style names",
                # "ALL-INGWAY",
                # "\tAll known gateways in TENEX/TOPS-20 INTERNET.GATEWAYS format",
                "DOMAINS",
                tab+"The entire top-level domain table (domains only)",
                ]
    elif cmd == "VERSION":
        resp = ["VERSION: "+get_version()]
    elif cmd == "HNAME": 
        resp = get_info_for_hname(args[0], timeout)
    elif cmd == "HADDR":
        resp = get_info_for_haddr(args[0], timeout)
    elif cmd == "ALL-INGWAY":
        resp = ["ERR : DIY : You have to build your own based on your local context! :"]
    elif cmd in "DOMAINS":
        # resp = ["ERR : DIY : You have to build your own based on your local context! :"]
        resp = get_domains()
    elif cmd in ["ALL","ALL-OLD","ALL-LISPM","ALL-LISPM-OLD","ALL-DOM"]: # Treat ALL-DOM as ALL
        # cache it, since it takes a long time to generate
        v = get_version()
        cf = cache_directory+"hosts."+cmd.lower()+"."+v
        resp,was_cached = get_cached_file(cf, conn, eol)
        if was_cached:
            return resp
        resp = get_table(timeout, nodom=cmd.endswith("-OLD"), lispm_format=("-LISPM" in cmd))
        save_cached_file(cf,resp)
    elif conn is not None:
        print("Bad command received from {}".format(conn.remote), file=sys.stderr)
    if debug:
        print("Sending response ({} lines)".format(len(resp)), file=sys.stderr)
    if conn is not None:
        conn.send_data(eol.join(map(lambda s:bytes(s,"ascii"),resp))+eol)
    return resp

def save_cached_file(cf,resp):
    try:
        import glob
        old = cf.rsplit(".", maxsplit=1)[0]+".*"
        for fn in glob.glob(old):
            try:
                if debug:
                    print("Removing old cache file {}".format(fn), file=sys.stderr)
                os.remove(fn)
            except OSError as m:
                if debug:
                    print("Failed to remove old cache file {}: {}".format(fn, m), file=sys.stderr)
        with open(cf,"w") as f:
            for line in resp:
                print(line, file=f)
    except PermissionError as m:
        if debug:
            print("Failed saving table to {}: {}".format(cf,m), file=sys.stderr)

def get_cached_file(cf, conn, eol):
    if os.path.isfile(cf) and time.time() - os.path.getmtime(cf) < cache_time:
        if debug:
            print("Cached file {} exists (age {}, ct {}), sending that".format(cf,time.time() - os.path.getmtime(cf), cache_time),
                  file=sys.stderr)
        try:
            with open(cf) as f:
                if conn is None:
                    return [line.rstrip('\r\n') for line in f],True
                else:
                    ll = [bytes(line.rstrip('\r\n'),"ascii") for line in f]
                    if debug:
                        print("Sending {} lines to {}".format(len(ll), conn), file=sys.stderr)
                    conn.send_data(eol.join(ll)+eol)
                    return None,True
        except (PermissionError,FileNotFoundError) as m:
            if debug:
                print("Error reading {}: {}".format(cf,m), file=sys.stderr)
    elif debug and os.path.isfile(cf):
        print("File cache timed out for {}: age {}".format(cf, time.time() - os.path.getmtime(cf)),
              file=sys.stderr)
    return None,False

def get_all_chaos_hosts(nohosts=False, nonets=True, nodoms=False, noaliases=False, noversions=False):
    # The root of all info is the address domain.
    z = dns.zone.from_xfr(dns.query.xfr(dns_resolver_address, chaos_address_domain, rdclass=dns.rdataclass.CH))
    if not nohosts:
        # All PTRs that have a real address
        ahpairs = sorted([(int(a.to_text(),8),x.target.to_text(omit_final_dot=True)) for (a,_,x) in z.iterate_rdatas(dns.rdatatype.PTR) if int(a.to_text(),8) & 0xff != 0],key=lambda x:x[0]) if not nohosts else []
        # Bah. Want them in address-sorted order, but no duplicates
        hosts = []
        for (a,h) in ahpairs:
            if h not in hosts:
                hosts.append(h)
    else:
        hosts = None
    # All PTRs that have a network address
    nets = sorted([(int(a.to_text(),8)>>8, x.target.to_text(omit_final_dot=True)) for (a,_,x) in z.iterate_rdatas(dns.rdatatype.PTR) if int(a.to_text(),8) & 0xff == 0],key=lambda x:x[0]) if not nonets else None
    # Parent of each PTR that has a real address
    if not nodoms or not noaliases or not noversions: # Need doms for aliases and versions
        doms = {x.target.parent().to_text(omit_final_dot=True) for (a,_,x) in z.iterate_rdatas(dns.rdatatype.PTR) if int(a.to_text(),8) & 0xff != 0 and "." in x.target.parent().to_text(omit_final_dot=True)}
    else: 
        doms = None
    if not noaliases:
        aliases = get_all_cnames(doms)
        # Make empty alias entries for those w/o cnames
        aliases |= {h:[] for h in hosts if h not in aliases}
        # Also add aliases w/o domain when they are unique.
        aliases = make_short_aliases(aliases)
    else:
        aliases = None
    # Versions of all the domains
    if not noversions:
        # We already have the address zone
        versions =  sorted([(z.origin.to_text(),z.get_soa().serial)] +\
                           [get_soa_version(d) for d in doms if get_soa_version(d) is not None],
                           # sort by domain name
                           key=lambda x:x[0])
    else:
        versions = None
    return hosts,nets,doms,aliases,versions

@functools.cache
def get_soa_version(dom, timeout=2):
    v = DNSRecord(dns.rdatatype.SOA, dom, lambda x,y:x.serial, timeout=timeout)
    if v is not None:
        return (dom, v.result[0])
    
def make_short_aliases(alist):
    # alist is dict realname->aliases, all with domain
    nalist = dict()             # This is the result
    # traverse all keys, collect shortnames for realname and aliases (removing local duplicates)
    def al_check(real, aliases, shorts):
        nalist[real] = aliases.copy()  # copy longnames
        # These are the shortnames for real
        # Use a set to remove duplicates, but case-insensitive
        rs = CasefoldSet({real.split(".",maxsplit=1)[0]})
        als = CasefoldSet(map(lambda n:n.split(".",maxsplit=1)[0],aliases))
        short = rs | als
        # This is how they overlap with previous shortnames
        overlap = short & shorts # intersection
        # Don't add those, and go over shortnames for previously copied, removing them.
        if len(overlap) > 0:
            short = short - overlap # remove the overlapping ones
            for r,a in nalist.items():
                o = CasefoldSet(a) & overlap # intersection
                for oa in o:
                    if oa in nalist[r]:
                        nalist[r].remove(oa)
        nalist[real] += short   # side effect: add shortname aliases
        # Return the total shortnames, so they can be passed on to later entries.
        return shorts | short
    shorts = CasefoldSet()
    for r,a in alist.items():
        shorts = al_check(r,a, shorts)
    return nalist

def get_all_cnames(doms):
    cnames = []
    for d in doms:
        cnames += get_cnames(d)
    # Return a unified dict from realname to aliases
    return {r0:[a for (r,a) in cnames if r==r0] for r0 in {r for (r,_) in cnames}}

@functools.cache
def get_cnames(dom):
    z = dns.zone.from_xfr(dns.query.xfr(dns_resolver_address, dom, rdclass=dns.rdataclass.CH, relativize=False), relativize=False)
    # (realname, alias) pairs
    return [(s.target.to_text(omit_final_dot=True),a.to_text(omit_final_dot=True)) for (a,_,s) in z.iterate_rdatas(dns.rdatatype.CNAME)]

def get_domains():
    _,_,doms,_,_ = get_all_chaos_hosts(nohosts=True, noaliases=True, nonets=True, noversions=True)
    # No addresses, sorry, but at least something? :-)
    return ["BEGIN:",
            "; You have to find the servers yourself, sorry."]+\
            ["DOMAIN :: {} :".format(d) for d in sorted(doms,key=lambda x:x.lower())]+\
            ["END:"]

# Return a hash of all zones and serials
def get_version():
    _,_,_,_,versions = get_all_chaos_hosts(nohosts=True, nodoms=True, noaliases=True)
    return make_version(versions)
def make_version(versions):
    import hashlib
    # Get something humanly understandable too
    maxver = max(versions,key=lambda x:x[1])[1]
    # MD5 is enough I think
    return "{}-{}".format(maxver,hashlib.md5(bytes("{!r}".format(versions),"ascii"), usedforsecurity=False).hexdigest())

def get_table(timeout, nodom=False, lispm_format=False):
    from datetime import datetime, timezone
    import textwrap
    hosts, nets, domains, aliases, versions = get_all_chaos_hosts(nonets=not(lispm_format))
    resp = []
    # Add comment with version and serials, use textwrap to prettify it
    resp += ["; Host table version {},".format(make_version(versions)),
             "; generated "+datetime.now().astimezone().strftime("%F %T %z (%Z)")+".",
             ";"]
    sv = sorted(versions,key=lambda p:p[0].lower())
    # Wrap the zone serial descriptions, but avoid linebreaks within a zone description
    resp += map(lambda l:l.replace("_"," "),
                textwrap.wrap("Based on Chaos DNS zones "+\
                              ", ".join(map(lambda p:"{}_serial_{}".format(p[0],p[1]),
                                            sv[:-1]))+", and {}_serial_{}".format(sv[-1][0],sv[-1][1])+".",
                              width=78,break_on_hyphens=False,initial_indent="; ",subsequent_indent="; "))
    resp += [";"]
    if lispm_format and nets and len(nets) > 0:
        # Only include networks for LISPM format (where it is useful)
        resp += ["; Network{} (decimal):".format("s" if len(nets) != 1 else ""),
                 ";"]
        for (nnum,nnam) in nets:
            resp += ["NET {}, {}".format(nnum,nnam)]
        resp += [";"]           # visual separator
    else:
        # don't include NETWORKs since the numbers are Chaos-specific.
        # @@@@ Consider looking for IP network names, RFC1101?
        # @@@@ But (1) very few IP addresses in data, and (2) nobody implements 1101 anyway?
        pass
    # DOMAIN is useless and makes TOPS-20 barf
    if len(hosts) > 0:
        resp += ["; Host{}:".format("s" if len(hosts) != 1 else ""),
                 ";"]
    for h in hosts:
        resp += get_info_for_hname(h, timeout, nodom=nodom, aliases=aliases[h] if h in aliases else None, lispm_format=lispm_format)
    return ["BEGIN:"] + resp + ["END:"]

def get_info_for_haddr(haddr, timeout, nodom=False):
    if (isinstance(haddr, str) and re.match("^[0-7]+$", haddr)) or (isinstance(haddr,int) and haddr <= 0xffff):
        if isinstance(haddr, str):
            haddr = int(haddr, 8)
        hptr = "{:o}.{}".format(haddr, chaos_address_domain)
        cl = "CH"
    else:
        hptr = ipaddress.ip_address(haddr).reverse_pointer
        cl = "IN"
    hname = DNSRecord(dns.rdatatype.PTR, hptr, lambda a,x: a.target.to_text(), timeout=timeout, rclass=cl).result
    if hname and isinstance(hname,list) and len(hname) > 0:
        hname = hname[0]
        r = get_info_for_hname(hname, timeout, nodom=nodom)
    else:
        r = None
    if r is None or len(r) == 0:
        r = ["ERR : ADRNFD : Address not found :"]
    return r

def get_host_info(name, timeout=2):
    hinfo = {}
    a = []
    try:
        # Look for CHaosnet data manually. IP addresses are gotten from gethostbyname_ex.
        h = dns.query.udp(dns.message.make_query(name, dns.rdatatype.ANY, rdclass=dns.rdataclass.CH), dns_resolver_address, timeout=timeout)
        aname = None
        if len(h.answer) > 0:
            # Pick up the expanded/pretty name from the answer
            aname = h.answer[0].name.to_text(omit_final_dot=True)
            # Did we get a HINFO record?
            hin = next((rr for rr in h.answer if rr.rdtype == dns.rdatatype.HINFO),None)
            if hin is not None:
                hinfo['os'] = hin[0].os.decode()
                hinfo['cpu'] = hin[0].cpu.decode()
            # Get addresses (they are all collected in one RRSet)
            a = [d.address for d in next((rr for rr in h.answer if rr.rdtype == dns.rdatatype.A),None) 
                 # @@@@ maybe care about this in the future?
                 # if d.domain.to_text().upper() == chaos_address_domain
                 ]
    except dns.exception.DNSException as e:
        print("Error", e, file=sys.stderr)
        return None
    a.sort()                    # Sort the addresses
    return {'name': [name if aname is None else aname], 'addrs':a, 'hinfo':hinfo}

def get_info_for_hname(hname, timeout, nodom=False, aliases=None, lispm_format=False):
    resp = ["ERR : NAMNFD : Name not found :"] # Default response
    info = get_host_info(hname, timeout=timeout)
    try:
        name,_,ips = socket.gethostbyname_ex(hname)
        if ips:
            # Only save non-private IP addrs
            info['addrs'] += [i for i in ips if not ipaddress.ip_address(i).is_private]
            gotip = True
            # Don't collect name or aliases from gethostbyname_ex, it can pick them up through sharing private IPs
    except socket.error as msg:
        pass
    if aliases is not None:
        for a in aliases:
            if a.lower() not in map(lambda x:x.lower(),info['name']):
                info['name'].append(a)
    # Did we at least get some addresses?
    if info and 'addrs' in info and info['addrs']:
        if nodom:               # Make a list of unique short names
            info['name'] = list(CasefoldSet([n.split(".", maxsplit=1)[0] for n in info['name']]))
        if lispm_format:
            ads = ["CHAOS {:o}".format(a) if isinstance(a,int) else "INTERNET {}".format(a) for a in info['addrs']]
        else:
            ads = ["CHAOS {:o}".format(a) if isinstance(a,int) else a for a in info['addrs']]
        cpu = (info['hinfo']['cpu'] if 'hinfo' in info and 'cpu' in info['hinfo'] else "UNKNOWN")
        os = (info['hinfo']['os'] if 'hinfo' in info and 'os' in info['hinfo'] else "UNKNOWN")
        if lispm_format:
            # RFC 608
            resp = ["HOST "+info['name'][0]+", "+\
                    (ads[0] if len(ads) < 2 else "["+", ".join(ads)+"]") +\
                    ", USER, {}, {}".format(os.upper(),cpu.upper()) +\
                    ((", ["+", ".join(info['name'][1:])+"]") if len(info['name']) > 1 else "")]
        else:
            # RFC 952
            resp = ["HOST : " + ", ".join(ads) +\
                    " : "+", ".join(info['name'])+" : "+ cpu + " : "+ os +\
                    " ::"]          # Never any WKS
    else:
        if debug:
            print("Not enough info for {}: {!r}".format(hname, info), file=sys.stderr)
        return ["ERR : NAMNFD : Name not found :"]
    return resp

def nic_server(conn, timeout=2, rfc_args=None):
    try:
        if rfc_args is None:
            import concurrent.futures
            # Try some robustness: require a command within command_timeout seconds
            # cf https://coderivers.org/blog/python-timeout/
            with concurrent.futures.ThreadPoolExecutor() as exc:
                f = exc.submit(conn.get_line)
                try:
                    line = f.result(timeout=command_timeout)
                except TimeoutError:
                    print("Timeout reading command from {}".format(conn.remote), file=sys.stderr)
                    conn.close()
                    return
        else:
            # Got some already in the RFC
            line = rfc_args
        if debug:
            print("Got command line {}".format(line), file=sys.stderr)
        cmd = (str(line,"ascii") if isinstance(line,bytes) else line).strip().split(" ",maxsplit=1)
        if debug:
            print("Command {!r} args {!r}".format(cmd[0],cmd[1:]), file=sys.stderr)
        resp = nic_server_response(conn, cmd[0].upper(), cmd[1:], timeout=timeout)
    except (ChaosError, OSError) as m:
        if debug:
            print(m, file=sys.stderr)
    finally:
        try:
            conn.close()
        finally:
            return

if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description="NIC Hostname Server")
    parser.add_argument("-d",'--debug',dest='debug',action='store_true',
                            help='Turn on debug printouts')
    parser.add_argument("-s",'--dns-server',default=dns_resolver_name,
                            help='DNS server to use, default '+dns_resolver_name)
    parser.add_argument("--cache-directory",default=cache_directory,
                        help="Directory where to cache generated tables, default "+cache_directory)
    parser.add_argument("--cache-time",default=cache_time//60,type=int,
                        help="How many minutes to cache generated tables, default "+str(cache_time//60))
    parser.add_argument("--command-timeout",default=command_timeout,type=int,
                        help="Timeout for receiving command from remote end (seconds), default "+str(command_timeout))
    # Maybe do this?
    # parser.add_argument("-A",'--chaos-address-domain',default=chaos_address_domain,
    #                         help='Domain where Chaosnet addresses are, default '+chaos_address_domain)
    parser.add_argument("-t",'--timeout',default=2,type=int,
                            help='DNS timeout in seconds, default 2')
    parser.add_argument("-m",'--maxthreads',default=10,type=int,
                            help='Max number of active threads/connections, default 10')
    pgroup = parser.add_mutually_exclusive_group()
    pgroup.add_argument("-T","--tcp", action='store_true',
                        help="Use TCP rather than Chaosnet")
    pgroup.add_argument("-C","--chaos", action='store_true',
                        help="Use Chaosnet rather than TCP")
    parser.add_argument("cmd", nargs='?', help="Run this command (instead of starting the server)")
    parser.add_argument("args", nargs='*', help="with these args")
    
    args = parser.parse_args()

    dns_resolver_address = set_dns_resolver_address(args.dns_server)
    # Maybe do this?
    # if args.chaos_address_domain:
    #     chaos_address_domain = args.chaos_address_domain.upper()

    if args.debug:
        debug = True
        print(args, file=sys.stderr)
        print("Using DNS addr {}".format(dns_resolver_address))

    if args.cache_directory:
        if not(os.path.isdir(args.cache_directory)) or not(args.cache_directory.endswith("/")):
            print("Bad --cache-directory {!r} - must be a directory and end with /".format(args.cache_directory),
                  file=sys.stderr)
            exit(1)
        cache_directory = args.cache_directory
    if args.cache_time:
        if args.cache_time < 0:
            print("Bad --cache-time {!r} - must be non-negative".format(args.cache_time), file=sys.stderr)
            exit(1)
        cache_time = args.cache_time*60 # minutes to secodns
    if args.command_timeout:
        if not(args.command_timeout > 0):
            print("Bad --command-timeout {!r} - must be positive".format(args.command_timeout), file=sys.stderr)
            exit(1)
        command_timeout = args.command_timeout

    if args.cmd:
        # Shortcut for debugging server
        resp = nic_server_response(None, args.cmd.upper(), args.args)
        print("\n".join(resp), file=sys.stdout)
        exit(0)

    if not args.tcp and not args.chaos:
        print("Neither TCP nor Chaos was specified, using TCP.", file=sys.stderr)
        args.tcp = True

    while True:
        try:
            if args.chaos:
                c = StreamConn()
            elif args.tcp:
                c = TCPconn()
            c.set_debug(debug)
            # The contact name is the service name, see https://www.iana.org/assignments/service-names-port-numbers?page=3
            h = c.listen("HOSTNAME" if args.chaos else 101)
            if debug:
                print("Conn from {}".format(h), file=sys.stderr)
            rfcargs = None
            if args.chaos:
                if len(h) > 0 and len(h[1]) > 0:
                    rfcargs = h[1]
                c.send_opn()
            xec = threading.Thread(target=nic_server, args=(c, args.timeout, rfcargs))
            xec.start()
        except (BrokenPipeError, OSError, ChaosError) as msg:
            if debug:
                print("Error: {}".format(msg), file=sys.stderr)
            # Could be cbridge crashed?
            time.sleep(10)
            continue
        finally:
            while threading.active_count() > args.maxthreads:
                # Wait until some terminate and free up
                if debug:
                    print("Active threads now {}, sleeping".format(threading.active_count()), file=sys.stderr)
                time.sleep(3)

#!/usr/bin/env python3
#
# Copyright © 2022-2026 Björn Victor (bjorn@victor.se)
# Chaosnet client for TELNET protocol (not SUPDUP, just to keep it simple for now)
# Demonstrates the high-level python library for Chaosnet.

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

# TODO:
# - check CR NUL etc
# - add timeout on outstanding requests
# - review noopts/telnet options, they are not handled consistently

import socket, sys, threading, os
from datetime import datetime
import tty, termios
import shutil
from enum import IntEnum, auto

from chaosnet import StreamConn, PacketConn, ChaosError
from TCPconn import TCPconn     # for fun and debug, and usefulness

# -d
debug = False
# -i
iacdebug = False
# -w
naws = True                     # default on
# -p
packetp = False
noopts = False

ttytype = os.getenv("TERM")     # Default terminal type
location = os.getenv("CONSOLE_LOCATION") # Default location

# For temp switching between tty modes
cbreak_modes = None
raw_modes = None

def dprint(*args, **kwargs):
    print(*args, **kwargs, file=sys.stderr)

# Telnet commands
class TelnetCommand(IntEnum):
    SE = 240
    NOP = auto()
    MARK = auto()
    BRK = auto()                # break
    IP = auto()
    AO = auto()
    AYT = auto()
    EC = auto()
    EL = auto()
    GA = auto()
    SB = auto()
    WILL = auto()
    WONT = auto()
    DO = auto()
    DONT = auto()
    IAC = auto()

# Telnet options
# see https://www.iana.org/assignments/telnet-options/telnet-options.xhtml
class TelnetOption(IntEnum):
    BINARY = 0
    ECHO = 1
    SUPRGA = 3
    STATUS = 5
    TIMING_MARK = 6
    RCTE = 7
    LOGOUT = 18
    SUPDUP = 21
    SUPDUP_OUTPUT = 22
    SEND_LOC = 23
    TTYTYPE = 24
    WINSIZE = 31
    TSPEED = 32
    REMOTE_FLOW = 33
    LINEMODE = 34
    XLOCATION = 35
    ENV = 36
    AUTHENTICATION = 37
    ENCRYPT = 38
    NEW_ENV = 39
    # Handle unknown options too
    @classmethod
    def _missing_(cls, value):
        # reject anything other than an int
        if not isinstance(value, int):
            raise ValueError(f"I don't like {str(type(value))} values: {value!r}")
        # Dynamically create a pseudo-member for the undefined value
        pseudo_member = int.__new__(cls, value)
        pseudo_member._name_ = f"Option_{value}"
        pseudo_member._value_ = value
        return pseudo_member

# Things we can do (initial list). WINSIZE and TTYTYPE are added if we are to handle them.
acceptable_options = [TelnetOption.ECHO, TelnetOption.SUPRGA, TelnetOption.STATUS, TelnetOption.BINARY]

refused_options = []            # Just to keep track for debugging

# @@@@ RFC 1143 says we "should" keep track of WILL separately from WONT, etc.
outstanding_will = []   # The options we asked for permission to en/disable at this end (using WILL or WONT)
outstanding_do = []   # The options we asked the other end to en/disable (using DO or DONT)
enabled_here = []     # The options we have enabled
enabled_there = []    # The options they have enabled

def trans_binary_mode_there():
    return TelnetOption.BINARY in enabled_there
def trans_binary_mode_here():
    return TelnetOption.BINARY in enabled_here
def do_window_size():
    return TelnetOption.WINSIZE in enabled_here
def do_location():
    return TelnetOption.SEND_LOC in enabled_here

# We got an IAC; handle the continuation: IAC, WILL/WONT/DO/DONT, SB etc.
# Return any data remaining after handling the continuation
def handle_iac(sock, data):
    while len(data) < 1:      # We need at least one byte
        data = data + sock.get_message(1)
    cmd = TelnetCommand(data[0])
    if cmd == TelnetCommand.IAC:
        if debug or iacdebug:
            dprint("< [IAC IAC]\r")
        print(chr(data[0]),end='',flush=True)
        return data[1:]
    elif cmd in [TelnetCommand.WILL, TelnetCommand.WONT, TelnetCommand.DO, TelnetCommand.DONT]:
        while len(data) < 2:      # We need at least two bytes
            data = data + sock.get_message(1)
        opt = TelnetOption(data[1])
        return handle_cmd_opt(sock, cmd, opt, data)
    elif cmd == TelnetCommand.SB: # Subnegotiation: collect data until IAC SE
        return handle_subnegotiation(sock, data[1:])
    elif cmd in [TelnetCommand.NOP, TelnetCommand.MARK, TelnetCommand.GA]:
        # ITS sends NOP early on, TOPS-20 sends MARK when logging out, inetutils now and then.
        if debug or iacdebug:
            dprint("< [IAC {}]\r".format(cmd.name))
        return data[1:]
    else:
        # Undefined commands are OK in binary mode
        if not(trans_binary_mode_there()) and (debug or iacdebug):
            dprint("[Unhandled Telnet command {}]\r".format(cmd.name))
        return data[1:]

# Handle IAC option negotiation
def handle_cmd_opt(sock, cmd, opt, data):
    if debug or iacdebug:
        dprint("< [IAC {} {}]\r".format(cmd.name, opt.name))
    option_handler(opt).handle_cmd(sock, cmd)
    if debug:
        dprint("[Handled {} {}, returning {} bytes of data]\r".format(cmd.name,opt.name, len(data[2:])))
    return data[2:]


def send_command(sock,cmd):
    # cmd without the IAC
    sock.send_data(bytes([TelnetCommand.IAC])+bytes(cmd))
    if debug or iacdebug:
        if cmd[0] in range(251,254+1):
            dprint("> send IAC {} {}\r".format(cmd[0].name, cmd[1].name))
        else:
            dprint("> send IAC {}\r".format(cmd[0].name))
def send_will_request(sock, opt):
    add_outstanding(TelnetCommand.WILL, opt)
    send_will(sock,opt)
def send_will(sock, opt):
    send_command(sock,[TelnetCommand.WILL, opt])
def send_wont(sock, opt):
    send_command(sock,[TelnetCommand.WONT, opt])
def send_do_request(sock, opt):
    add_outstanding(TelnetCommand.DO, opt)
    send_do(sock,opt)
def send_do(sock, opt):
    send_command(sock,[TelnetCommand.DO, opt])
def send_dont(sock, opt):
    send_command(sock,[TelnetCommand.DONT, opt])

def send_command_option(sock, cmd, opt):
    if cmd in [TelnetCommand.WILL, TelnetCommand.WONT] and is_outstanding_will_wont(cmd, opt):
        if iacdebug:
            dprint("[{} {}: Already outstanding WILL/WONT {}, not sending command]\r".format(cmd, opt, opt))
        return
    elif cmd in [TelnetCommand.DO, TelnetCommand.DONT] and is_outstanding_do_dont(cmd, opt):
        if iacdebug:
            dprint("[{} {}: Already outstanding DO/DONT {}, not sending command]\r".format(cmd, opt, opt))
        return
    add_outstanding(cmd, opt)
    send_command(sock,[cmd,opt])

def send_subneg(sock, vals):
    # Send IAC SB vals IAC SE
    # Make sure to quote IACs
    vals = vals.replace(b"\xff",b"\xff\xff")
    if debug or iacdebug:
        # Can't use print while possibly executing print, in a signal handler
        if vals[0] in [TelnetOption.TTYTYPE, TelnetOption.STATUS]:
            os.write(sys.stderr.fileno(), bytes("> [Send subneg {} {} {!r}]\r\n".format(TelnetOption(vals[0]).name, 
                                                                                        "SEND" if vals[1] ==1 else "IS" if vals[1] == 0 else vals[1], vals[2:]),"ascii"))
        else:
            os.write(sys.stderr.fileno(), bytes("> [Send subneg {} {}]\r\n".format(TelnetOption(vals[0]).name, vals[1:]),"ascii"))
    sock.send_data(bytes([TelnetCommand.IAC, TelnetCommand.SB])+vals+bytes([TelnetCommand.IAC, TelnetCommand.SE]))

def send_window_size(sock):
    size = shutil.get_terminal_size()
    if debug:
        os.write(sys.stderr.fileno(), bytes("[Sending window size {}x{}: {} {} {} {} {}]\r\n".format(size.columns, size.lines, TelnetOption.WINSIZE, size.columns>>8,size.columns&0xff,size.lines>>8,size.lines&0xff), "ascii"))
    send_subneg(sock,bytes([TelnetOption.WINSIZE, size.columns>>8,size.columns&0xff,size.lines>>8,size.lines&0xff]))

def handle_window_resize(sock):
    if debug:
        os.write(sys.stderr.fileno(), bytes("Terminal window resized: {}\r\n".format("sending new size" if do_window_size() else "but NAWS disabled"),"ascii"))
    if do_window_size():
        send_window_size(sock)

def is_outstanding_will_wont(cmd, opt):
    return opt in outstanding_will
def is_outstanding_do_dont(cmd, opt):
    return opt in outstanding_do
def add_outstanding(cmd, opt):
    if cmd in [TelnetCommand.WILL,TelnetCommand.WONT]:
        outstanding_will.append(opt)
    elif cmd in [TelnetCommand.DO,TelnetCommand.DONT]:
        outstanding_do.append(opt)
def remove_outstanding(cmd, opt):
    if cmd in [TelnetCommand.WILL,TelnetCommand.WONT]:
        outstanding_will.remove(opt)
    elif cmd in [TelnetCommand.DO,TelnetCommand.DONT]:
        outstanding_do.remove(opt)

def is_acceptable(opt):
    return opt in acceptable_options
def add_acceptable(opt):
    if not opt in acceptable_options:
        acceptable_options.append(opt)
def remove_acceptable(opt):
    if opt in acceptable_options:
        acceptable_options.remove(opt)

def is_enabled_here(opt):
    return opt in enabled_here
def add_enabled_here(opt):
    if iacdebug or debug:
        dprint("[Option {} is now enabled on our side]\r".format(opt.name))
    enabled_here.append(opt)
def remove_enabled_here(opt):
    if iacdebug or debug:
        dprint("[Option {} is now disabled on our side]\r".format(opt.name))
    enabled_here.remove(opt)
def is_enabled_there(opt):
    return opt in enabled_there
def add_enabled_there(opt):
    if iacdebug or debug:
        dprint("[Option {} is now enabled on their side]\r".format(opt.name))
    enabled_there.append(opt)
def remove_enabled_there(opt):
    if iacdebug or debug:
        dprint("[Option {} is now disabled on their side]\r".format(opt.name))
    enabled_there.remove(opt)

# The mess is now in handle_cmd here
class OptionHandler:
    opt = None
    def __init__(self, opt):
        self.opt = opt
    # Do any effects needed for your option
    def enable_local_effect(self, sock):
        pass
    def disable_local_effect(self, sock):
        pass
    def enable_remote_effect(self, sock):
        pass
    def disable_remote_effect(self, sock):
        pass
    # Handle the response for your option
    def handle_response(self, cmd):
        pass
    # Handle a received subnegotiation for your option
    def handle_subnegotiation(self, sock, data):
        if True or iacdebug:
            dprint("[Unhandled subnegotiation for {}: {!r}]\r".format(self.opt, data))
            if not is_enabled_here(self.opt):
                dprint("[Option {} is not enabled, so subnegotiation is illegal.]\r".format(self.opt.name))
        pass
    # The "working horse" of it all, not to be specialized.
    def handle_cmd(self, sock, cmd):
        # @@@@ clean this up? It's very symmetric.
        if is_outstanding_will_wont(cmd, self.opt) and cmd in [TelnetCommand.DO, TelnetCommand.DONT]:
            # this is a response to our outstanding request
            if iacdebug or debug:
                dprint("[Handling outstanding WILL/WONT {}]\r".format(self.opt.name))
            remove_outstanding(TelnetCommand.WILL, self.opt)
            match cmd:
                case TelnetCommand.DO:
                    # They said OK to our WILL
                    add_enabled_here(self.opt) # so note that it is now enabled,
                    self.enable_local_effect(sock)          # and perform an enabling effect, if any
                    self.handle_response(cmd)
                case TelnetCommand.DONT:
                    if is_enabled_here(self.opt):
                        remove_enabled_here(self.opt)
                        self.disable_local_effect(sock)
                        self.handle_response(cmd)
        elif is_outstanding_do_dont(cmd, self.opt) and cmd in [TelnetCommand.WILL, TelnetCommand.WONT]:
            remove_outstanding(TelnetCommand.DO, self.opt)
            if iacdebug or debug:
                dprint("[Handling outstanding DO/DONT {}]\r".format(self.opt.name))
            match cmd:
                case TelnetCommand.WILL:
                    # They said OK to our DO
                    add_enabled_there(self.opt)
                    self.handle_response(cmd)
                    self.enable_remote_effect(sock)
                case TelnetCommand.WONT:
                    if is_enabled_there(self.opt):
                        remove_enabled_there(self.opt)
                        self.handle_response(cmd)
                        self.disable_remote_effect(sock)
        elif is_outstanding_do_dont(cmd, self.opt) or is_outstanding_will_wont(cmd, self.opt):
            remove_outstanding(cmd, self.opt)
            dprint("[Received {} {} unexpectedly]\r".format(cmd.name, self.opt.name))
        else:
            # This is a request for us to handle
            if iacdebug or debug:
                dprint("[Handling reqeuest: {} {}]\r".format(cmd.name, self.opt.name))
            match cmd:
                case TelnetCommand.DO:
                    if not is_enabled_here(self.opt): # Ignore if already enabled
                        if is_acceptable(self.opt):
                            add_enabled_here(self.opt)
                            send_will(sock, self.opt)
                            self.enable_local_effect(sock)
                        else:
                            refused_options.append(self.opt)
                            send_wont(sock, self.opt)
                case TelnetCommand.WILL:
                    if not is_enabled_there(self.opt): # Ignore if already enabled
                        if is_acceptable(self.opt):
                            add_enabled_there(self.opt)
                            send_do(sock, self.opt)
                            self.enable_remote_effect(sock)
                        else:
                            refused_options.append(self.opt)
                            send_dont(sock, self.opt)
                case TelnetCommand.DONT:
                    if is_enabled_here(self.opt):
                        remove_enabled_here(self.opt)
                        send_wont(sock, self.opt)
                        self.disable_local_effect(sock)
                case TelnetCommand.WONT:
                    if is_enabled_there(self.opt):
                        remove_enabled_there(self.opt)
                        send_dont(sock, self.opt)
                        self.disable_remote_effect(sock)
                case _:
                    dprint("[Expected DO/DONT/WILL/WONT request, received {}]\r".format(cmd.name))

# Specific option handlers
class HandleSendLoc(OptionHandler):
    def enable_local_effect(self, sock):
        if location:
            send_subneg(sock,bytes([self.opt])+bytes(location,"ascii"))
        elif iacdebug:
            dprint("[Received DO {} but I don't know the location to send]\r".format(self.opt.name))
class HandleWinSize(OptionHandler):
    def enable_local_effect(self, sock):
        send_window_size(sock)
class HandleLogout(OptionHandler):
    def enable_local_effect(self, sock):
        dprint("[Remote wants us to log out!]\r")
    def enable_remote_effect(self, sock):
        # We can't close the conn here, since there may be output after this point (e.g. TOPS-20)
        dprint("[Remote end logging out, press any key]\r")
    def handle_response(self, cmd):
        if cmd == TelnetCommand.WONT:
            if iacdebug:
                dprint("[Server WONT LOGOUT, so closing instead]\r")
            sock.close()            # resulting AttributeError handled in input_handler
class HandleTtytype(OptionHandler):
    def handle_subnegotiation(self, sock, data):
        if debug or iacdebug:
            v = data[0]
            dprint("[Received subneg {} {} {!r}]\r".format(self.opt.name, "SEND" if v==1 else "IS" if v==0 else v,data[1:]))
        if data[0] == 1:        # Remote wants the next TTY type
            if self.opt in enabled_here:
                # Cf RFC1700: should be from the official list, "XTERM" and "DEC-VT100" etc
                # (but modern clients send whatever)
                send_subneg(sock,bytes([TelnetOption.TTYTYPE, 0])+bytes(ttytype or "VT100","ascii"))
            else:
                dprint("[TTYTYPE request without prior negotiation]\r")
        else:
            dprint("[Bad TTYTYPE sequence: got IAC SB TTYTYPE {}, expected 1 (SEND)]\r".format(data[1]))
class HandleStatus(OptionHandler):
    def handle_subnegotiation(self, sock, data):
        if debug or iacdebug:
            v = data[0]
            dprint("[Received subneg {} {} {!r}]\r".format(self.opt.name, "SEND" if v==1 else "IS" if v==0 else v,data[1:]))
        if data[0] == 1:        # Remote wants us to send status
            if self.opt in enabled_here:
                self.send_status(sock)
            else:
                dprint("[STATUS request without prior negotiation]\r")
        elif data[0] == 0:      # Remote is sending us their status
            if self.opt in enabled_there:
                self.print_status(data[1:])
            else:
                dprint("[STATUS response without prior negotiation]\r")
        else:
            dprint("[Bad STATUS sequence: got IAC SB STATUS {}, expected 1 (SEND) or 0 (IS)]\r".format(data[1]))
    def send_status(self, sock):
        olist = bytes()
        for o in enabled_here:
            olist += bytes([TelnetCommand.WILL, o])
        for o in enabled_there:
            olist += bytes([TelnetCommand.DO, o])
        # Send WINSIZE and TTYTYPE if they are enabled
        if is_enabled_here(TelnetOption.WINSIZE):
            size = shutil.get_terminal_size()
            # Quote any SE (240) as SE SE
            val = bytes([size.columns>>8,size.columns&0xff,size.lines>>8,size.lines&0xff]).replace(b"\xf0",b"\xf0\xf0")
            olist += bytes([TelnetCommand.SB, TelnetOption.WINSIZE])+vals+bytes([TelnetCommand.SE])
        if TelnetOption.TTYTYPE in enabled_here:
            # Probably no SE value in ttytype.
            olist += bytes([TelnetCommand.SB, TelnetOption.TTYTYPE])+bytes(ttytype or "VT100", "ascii")+bytes([TelnetCommand.SE])
        send_subneg(sock, bytes([TelnetCommand.STATUS])+olist)
    def print_status(self, data):
        olist = []
        sblist = []
        while len(data) > 0:
            cmd = TelnetCommand(data[0])
            opt = TelnetOption(data[1])
            if cmd == TelnetCommand.SB:
                e = data.find(TelnetCommand.SE) # Find the end
                if e:
                    while e < len(data) and data[e+1] == TelnetCommand.SE:
                        # Pass any quoted SE
                        e = data.find(TelnetCommand.SE, e+2)
                    # and unquote SE in data to be printed
                    sblist.append([opt, data[1:e].replace(b"\xf0\xf0",b"\xf0")])
                    data = data[e+1:] # skip over SE
                else:
                    dprint("[Bad STATUS {} SB sequence - no SE found]\r".format(opt.name))
                    return
            elif cmd in [TelnetCommand.WILL, TelnetCommand.DO]:
                olist.append([cmd,opt])
                data = data[2:]
            else:
                dprint("[Bad STATUS subcommand: {}]\r".format(cmd.name))
                # data = data[2:] # Guess 2?
                return          # No, bail out
        if len(olist)+len(sblist) > 0:
            dprint("Remote status:\r")
            dprint(" DO: "+", ".join(map(lambda x:x.name,[p[1] for p in olist if len(p) == 2 and p[0]==TelnetCommand.DO]))+"\r")
            dprint(" WILL: "+", ".join(map(lambda x:x.name,[p[1] for p in olist if len(p) == 2 and p[0]==TelnetCommand.WILL]))+"\r")
            if len(sblist) > 0:
                dprint(" Subnegotiation values:\r")
                for e in sblist:
                    dprint("  {}: {!r}\r".format(e[0].name, e[1]))
        else:
            dprint("Remote status empty: no options found?\r")

# Select a handler class for an option        
def option_handler(opt):
    match opt:
        case TelnetOption.SEND_LOC:
            return HandleSendLoc(opt)
        case TelnetOption.WINSIZE:
            return HandleWinSize(opt)
        case TelnetOption.LOGOUT:
            return HandleLogout(opt)
        case TelnetOption.TTYTYPE:
            return HandleTtytype(opt)
        case TelnetOption.STATUS:
            return HandleStatus(opt)
        case _:
            return OptionHandler(opt)

def handle_subnegotiation(sock, data):
    # Look for IAC SE
    e = data.find(bytes([TelnetCommand.IAC,TelnetCommand.SE]))
    while e < 0:
        # collect data until IAC SE found
        data = data + sock.get_message(1)
        e = data.find(bytes([TelnetCommand.IAC,TelnetCommand.SE]))
    opt = TelnetOption(data[0])
    option_handler(opt).handle_subnegotiation(sock,data[1:e]) # pass only the subneg value
    return data[e+2:]           # skip over IAC SE

# Handle input from remote
def input_handler(sock):
    data = []
    while True:
        try:
            data = sock.get_message(1) # Read a byte (or more, up to 488 bytes for Chaos PacketConn)
        except (OSError, ChaosError) as e: # , AttributeError
            if debug:
                dprint("\r\nError getting message: {}".format(e))
            # @@@@ Ideally we should make do_telnet_to_net terminate too.
            return
        if debug:
            dprint("\r\n<< read {} bytes from remote: {}\r".format(len(data) if data is not None else 0,data))
        if data is None:
            if debug:
                dprint("\r\ninput_handler got None for message, quitting")
            print("\r",file=sys.stdout,end='')
            return
        # Handle input starting at the beginning
        while len(data) > 0:
            # if debug:
            #     dprint("<< byte {}<{}: {}".format(i,len(data),data[i]))
            c = data[0]
            data = data[1:] # consume just one byte
            if c == TelnetCommand.IAC:            # IAC
                if debug:
                    dprint("< [IAC, data len {}]\r".format(len(data)))
                data = handle_iac(sock,data) # handle the IAC, get back data following the command
            else:
                if trans_binary_mode_there():
                    # With the binary transmission option in effect, the receiver should
                    # interpret characters received from the transmitter which are not
                    # preceded with IAC as 8 bit binary data (RFC 856)
                    print(chr(c),end='',flush=True)
                elif c == 0o15 and len(data) > 0 and data[0] == 0:  # CR NUL
                    print(chr(c), end='', flush=True)
                    data = data[1:] # Skip NUL
                elif c == 0o215:    # LISPM/Chaosnet newline
                    if debug and False:
                        dprint("[Newline]\r")
                    print("",flush=True) # newline
                elif c > 127:
                    if debug:       # This really shouldn't happen when not trans_binary_mode_there.
                        dprint("[8bit]\r")
                    print("[{:x}]".format(c),end='',flush=True) # @@@@ Print it in hex? Or as an 8-bit byte?
                else:
                    if debug and False:
                        dprint("[normal char {}]\r".format(c))
                    else:
                        print(chr(c),end='',flush=True)
        if debug:
            dprint("<< end of data\r")

# This is useful for handling cut-and-paste, with more than 1 char at-a-time
# TOPS-20 beeps when there is too much data, it seems.
def read_a_line(strm, maxlen=20):      #cf T20
    import select
    line = strm.read(1)
    while len(line) < maxlen and select.select([strm], [], [], 0) == ([strm], [], []):
        line = line+strm.read(1)
    return line

def init_telnet_options(sock):
    # Suggest suppressing GA
    send_do_request(sock,TelnetOption.SUPRGA)
    # Suggest suppressing GA here too
    send_will_request(sock,TelnetOption.SUPRGA)
    # Ask if they do STATUS
    send_do_request(sock,TelnetOption.STATUS)
    # And offer to do it here too
    send_will_request(sock,TelnetOption.STATUS)
    # Offer to send terminal window size
    if naws:
        send_will_request(sock,TelnetOption.WINSIZE)
        # In case they accept
        import signal
        signal.signal(signal.SIGWINCH, lambda sig,frm: handle_window_resize(sock))
    # See if they accept?
    send_will_request(sock,TelnetOption.SEND_LOC)

def handle_escape(sock, ch, tin):
    global debug, iacdebug
    if ch == b"?":
        dprint("Type the escape char (^^ or ^]) followed by a command character. Commands are:\r")
        for (c,s) in [("^^ or ^]","send escape character through"),
                      ("q","close the connection"),
                      ("l","logout from remote system, closing connection"),
                      ("^C","send IP (Interrupt Process)"),
                      ("^T","send AYT (Are You There)"),
                      ("L","set terminal location, if supported"),
                      ("s","show status of options"),
                      ("d","toggle debug"),
                      ("i","toogle iacdebug")]:
            dprint(" {:9s} {}\r".format(c,s))
        return None
    elif ch == b"l":
        # Ask for confirmation.
        dprint("Quit and logout? ", end='',flush=True)
        r = tin.read(1)
        if r[0] in range(0o40,0o177):
            dprint(str(r,"ascii"), end='')
        dprint("\r")
        if r != b"y" and r != b"Y":
            dprint("Not confirmed.\r")
            return None
        send_do_request(sock,TelnetOption.LOGOUT)
        # dprint("[Asking remote to log out]\r")
        return None             # wait for response
    elif ch == b"q":
        if debug:
            dprint("Closing socket\r")
        try:
            sock.close()
        # except AttributeError:
        #     pass
        finally:
            return True
    elif ch == b"d":
        debug = not debug
        dprint("Debug now {}\r".format(debug))
        return None
    elif ch == b"i":
        iacdebug = not iacdebug
        dprint("IACdebug now {}\r".format(iacdebug))
        return None
    elif ch == b"\x14":
        send_command(sock,[TelnetCommand.AYT])
        return None
    elif ch == b"\x03":
        send_command(sock,[TelnetCommand.IP])
        return None
    elif ch == b"L":
        if do_location():
            try:
                # Set cbreak mode while reading location.
                if iacdebug or debug:
                    dprint("Setting CBREAK\r")
                tty.setcbreak(tin, when=termios.TCSANOW)
                if cbreak_modes is not None:
                    termios.tcsetattr(tin, termios.TCSANOW, cbreak_modes)
                dprint("\rLocation: ", end='')
                # sys.stderr.flush()
                loc = tin.readline()
                if len(loc.strip()) == 0:
                    dprint("\rClearing location.\r")
                send_subneg(sock,bytes([TelnetOption.SEND_LOC])+loc.strip())
            finally:
                if iacdebug or debug:
                    dprint("Finally setting RAW again\r")
                tty.setraw(tin)
                if raw_modes is not None:
                    termios.tcsetattr(tin, termios.TCSANOW, raw_modes)
        else:
            dprint("[Setting location not supported by remote server, sorry]\r")
        return None
    elif ch == b"s":
        if iacdebug:
            dprint("Refused options: "+(", ".join(map(lambda x:x.name, refused_options)) if len(refused_options) > 0 else "None")+"\r")
        dprint("Local status:\r")
        dprint(" Enabled here: "+", ".join(map(lambda x:x.name, enabled_here))+"\r")
        dprint(" Enabled there: "+", ".join(map(lambda x:x.name, enabled_there))+"\r")
        # not implemented by ITS or TOPS-20 (yet), but e.g. by inetutils telnetd
        if TelnetOption.STATUS in enabled_there:
            send_subneg(sock,bytes([TelnetOption.STATUS,1]))
        return None
    else:
        return ch

def do_telnet_to_net(tin, sock):
    while True:
        try:
            line = read_a_line(tin)
            if debug:
                dprint("Input: {} length {}".format(line,len(line)))
            if line == b"\x1d" or line == b"\x1e":
                # ^] or ^^ pressed
                dprint("\r")
                dprint("Telnet escape - press q for quit, l for logout, ? to list other commands: ", end='')
                sys.stderr.flush()
                ch = tin.read(1)
                dprint("\r")
                line = handle_escape(sock, ch, tin)
                if line is None:
                    continue    # Nothing to send
                elif line is True:
                    return      # Quitting
        except EOFError:
            line = b"\x04"      # ^D
        # @@@@ Consider trans_binary_mode_here and CR NUL? (RFC 854 pp11-12)
        # Quote IAC
        sock.send_data(line.replace(b"\xff",b"\xff\xff"))
        # When a process has completed sending data to an NVT printer
        # and has no queued input from the NVT keyboard for further
        # processing (i.e., when a process at one end of a TELNET
        # connection cannot proceed without input from the other end),
        # the process must transmit the TELNET Go Ahead (GA) command.
        if not TelnetOption.SUPRGA in enabled_here:
            send_command([TelnetCommand.GA])
            
def telnet(host,contact="TELNET", options=None, tcp=False, telnetp=True, packetp=False):
    if tcp:
        sock = TCPconn()
    else:
        sock = StreamConn() if not packetp else PacketConn()
    sock.set_debug(debug)
    if sock is not None:
        sock.connect(host,contact,options=options)
        try:
            xec = threading.Thread(target=input_handler, args=(sock,))
            xec.start()
            with open("/dev/tty","rb", buffering=0) as tin:
                global cbreak_modes, raw_modes
                cbreak_modes = termios.tcgetattr(tin)
                tty.setraw(tin)
                raw_modes = termios.tcgetattr(tin)
                try:
                    if telnetp and not noopts:
                        init_telnet_options(sock)
                    do_telnet_to_net(tin, sock)
                except (ChaosError, OSError) as e:
                    if debug:
                        dprint("\r\n{}\r".format(e))
                except (BrokenPipeError) as e: # ,AttributeError
                    if debug:
                        dprint("\r\nBroken pipe: {}\r".format(e))
                finally:
                    if debug:
                        dprint("finally setting cbreak again\r")
                    tty.setcbreak(tin)
                    termios.tcsetattr(tin, termios.TCSANOW, cbreak_modes)
        finally:
            pass
    else:
        print("Connection failed")

if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description='Chaosnet telnet client',
                                     epilog='Escape characters: ^^ or ^]')
    parser.add_argument("-d",'--debug',dest='debug',action='store_true',
                            help='Turn on debug printouts')
    parser.add_argument("-i",'--iacdebug',dest='iacdebug',action='store_true',
                            help='Turn on IAC debug printouts')
    parser.add_argument("-p","--packet",dest='packetp',action='store_true',default=True,
                            help='Use packet mode (chaos_packet) instead of plain stream')
    parser.add_argument("-c","--contact",dest='contact', default="TELNET",
                            help="Contact, default TELNET (or port number, for TCP)")
    parser.add_argument("--telnet",dest='telnetp', action='store_true',
                            help="Use TELNET negotiations also for non-telnet contacts/ports")
    parser.add_argument("-t","--ttytype",dest='ttytype', default=None,
                            help="Terminal type to try to convey to the server, default {!r}".format(ttytype))
    parser.add_argument("-l","--location",dest='location', default=None,
                            help="Location to try to convey to the server"+(", default {!r}".format(location) if location else ", default $CONSOLE_LOCATION"))
    nawsgroup = parser.add_mutually_exclusive_group()
    nawsgroup.add_argument("-W","--no-naws", action='store_true',
                           help="Do not negotiate about terminal window size")
    nawsgroup.add_argument("-w","--naws",action='store_true', default=True,
                           help="Negotiate about terminal window size")
    parser.add_argument("-n","--noopts",action='store_true',
                            help="Don't negotiate about Telnet options")
    parser.add_argument("-T","--tcp",action='store_true',
                            help="Use TCP rather than Chaosnet(!)")
    # This doesn't seem to play nicely?
    # parser.add_argument("-L","--localecho",action='store_true',
    #                         help="Use local echo")
    parser.add_argument("host", help='The host to connect to')
    args = parser.parse_args()

    cargs=dict()
    if len(cargs) == 0:
        cargs = None

    if args.debug:
        debug = True
        dprint(args)
    if args.ttytype:
        if args.ttytype.lower() == "none":
            ttytype = None
        else:
            ttytype = args.ttytype
    if args.location:
        location = args.location
    if args.iacdebug:
        iacdebug = True
    if args.naws:
        naws = True
        add_acceptable(TelnetOption.WINSIZE)
    if args.no_naws:
        naws = False
        remove_acceptable(TelnetOption.WINSIZE)
    if args.noopts:
        noopts = True

    if ttytype is not None:
        add_acceptable(TelnetOption.TTYTYPE)

    try:
        telnet(args.host, args.contact, options=cargs, packetp=args.packetp, tcp=args.tcp, telnetp=(args.telnetp or (not noopts and (args.tcp and args.contact=="23") or args.contact.upper() == "TELNET")))
    except ChaosError as m:
        dprint("Chaosnet error: {}".format(m))
        sys.exit(1)
    except KeyboardInterrupt:
        pass

# Generating Barnacle

You are to generate an implementation for Barnacle. The implementation is done
in stages. First generate headers, and then after the user has approved your
header layout and implementation, generate the implementation.

The main documentation and specification is in `architecture.md`

The naming of some variables and the error codes may be inconsistent in the
document, but this is not extremely important.

## Protocol Notes

Don't invent new protocol fields or new protocol semantics. If there are
ambiguities or contradictions, ask to clarify in doc rather than guess.

The doc should be the single source of truth for this.

### Protocol Framing

The protocol can be framed using a simple TLV format.
The agent and the daemon should have the proper code in place to
encode/decode the commands.

## Generation/Structure Notes

Don't create 'core' or unnecessary nesting. Keep nesting flat unless otherwise
strictly required.

MySQL parser should go into its own directory

Avoid creating new files or expanding things. Focus on deletion and
consolidation rather than addition. You can create new files if you must, but
first prompt!

Most importantly, if something isn't properly understood, ASK -- and it is
better to ask open ended questions rather than generate a flood of information
and prompt me with choices.

Keep track of my overrides in naming, and apply that same pattern when generating
new functions.

## Specific Notes

1) bpftime/frida/ptrace/etc components are auto generated and should live
   inside its own directory, called 'ertl'
2) Calls to `poll()` or similar in the architecture file are demonstrative.
   functions should never block on I/O unless they are called independently
    and not part of the client's (non-ERTL) callstack
3) Daemon administration code should be in its own file.. and shouldn't be mixed
    with core daemon logic.
4) Implement the daemon's I/O with a proper event loop like libevent, libev,
   libuv, or native C++ coroutines.. whichever one is simpler to use.
5) Use modern atomic operations for C++ if using C++ code, it's 
   just noisy otherwise
6) I don't need to see performance tables. The performance improvement is due to
   using the cache, this is obvious. I don't need you to tell me this.
7) Periodically ensure that we don't have #include<> creep...
8) Avoid annoying, inefficient, and obtuse 'central dispatch' code unless this
   is specified by the user (me). Specifically, the system calls are performance
    sensitive and a proper function body should be generated for each.
9) Don't create markdown documents for me in `docs` -- instead, place it in
   `doc/aidocs`.
10) ffs, items in the arena are SHARED and are part of KERNEL MEMORY.
    don't fill them with random shit.
11) Use some kind of allocator for arena memory
12) Unless otherwise mentioned, there is no need to mantain compatibility with
    previous versions. So don't worry about changing constants unless they are
    mentioned in the documentation.
13) You don't need to check if registration is null under a lock. You only need
    to lock when registration is null and you need to do the registration itself
14) Try to actually implement and utilize the classes specified in the main
    doc file (architecture.md)
15) Use `limit` instead of `lim` in variable names.
16) Avoid using three-letter shorthands for stuff, `limit` not `lim` and
    `margin` not `mrg`, and `registry` not `reg`, ESPECIALLY when talking about
    struct/class members.

## Arena Allocation

defined in `arena-allocator.md`

## Layout Notes

- Configuration should get its own `src/config` directory, not inside common
- Controller Python script doesn't go into `src`. `src` is only for C/C++ code.
  put it inside a top-level `scripts/` or `bin/` directory.
- Monitor does not get its own directory. It goes into `daemon/`

## Verification

- Client process should be generic, and should be a mix of synchronous and
  asynchronous I/O
- Barnacle can attach and function both with already-running and newly created
  processes
- Client containers have no-to-minimal privileges, it should run with the same
  restrictions as a Kubernetes Pod or a computing unit in a standard cloud
  provider: no calls to BPF, no need to access filesystem, no root permissions,
  nothing; it is just a simple web app for all practical purposes.
- You should configure a MIX of client processes using both TLS and plain modes
  and both synchronous and asynchronous I/O, in Python and in C
- Start/Stop Attach/Detach and so on work flawlessly and as designed. There was
  a problem in Barnacle 1.0 where attaching didn't work as advertised. This
  should no longer be the case.
- Check with a client application that uses `libmysqlclient.so` as well
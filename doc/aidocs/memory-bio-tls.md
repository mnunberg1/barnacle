# TLS over memory BIOs (proposal, not implemented)

## Problem

Some TLS stacks drive OpenSSL with in-memory BIOs instead of handing it the
socket. Python's asyncio (`asyncio/sslproto.py`) is one: `SSL_write`/`SSL_read`
operate on an `SSLObject` whose BIOs are memory buffers, and the socket carries
only ciphertext through plain `send`/`recv`.

For these connections `SSL_get_fd(ssl)` is -1, so the agent cannot map the SSL
object to a socket, and the connection is never intercepted. It still works;
it just always goes to the origin server.

## Call order (CPython 3.13 asyncio)

All on the event-loop thread. The socket call is adjacent to the SSL call, not
nested in it.

- Write: `SSL_write` -> `outgoing.read()` (BIO_read of the ciphertext) ->
  `transport.write` -> `send(fd, ciphertext)`. The `send` is immediate unless
  the transport has a backlog, in which case it happens later from the
  writable callback.
- Read: socket readable -> `recv(fd, buf)` -> `incoming.write(buf)` ->
  `SSL_read` in a loop until `SSL_ERROR_WANT_READ`.

## Learning `ssl -> socket`

1. On `SSL_write(ssl)` with `SSL_get_fd(ssl) == -1`: let the write through, then
   snapshot the start of the pending ciphertext in `SSL_get_wbio(ssl)` with
   `BIO_get_mem_data` (a peek; nothing is consumed).
2. On a later `send(s, buf)` to an intercepted port, if `buf` starts with that
   snapshot, record `ssl -> s`.
3. From then on, `SSL_write(ssl)`/`SSL_read(ssl)` resolve to `s`, as if
   `SSL_get_fd` had returned it.

Notes:

- The write the binding is learned from is not intercepted; later ones are.
- Ciphertext is high-entropy, so a 16-32 byte prefix match does not collide.
- A deferred `send` still matches: the snapshot stays until one does.
- The binding is dropped when `s` is closed. A freed SSL object's pointer can
  be reused; re-check the match on writes and rebind on mismatch (or hook
  `SSL_free`).
- The read side can corroborate: `recv(s)` followed by `SSL_read(ssl)` on the
  same thread.

## Intercepting once bound

- Write: a cacheable query in `SSL_write` is suppressed as for socket-backed
  TLS; `SPLICE` and `CACHE_GET` go out on `s`. Nothing is encrypted, so the
  stack has nothing to send.
- Read: the daemon's reply makes `s` readable and the stack calls `recv`. The
  `recv` wrapper consumes the reply and returns a small placeholder. The stack
  feeds the placeholder into the read BIO and calls `SSL_read`; the `SSL_read`
  wrapper drains the placeholder from `SSL_get_rbio(ssl)` (BIO_read), serves
  the cached response, then reports `SSL_ERROR_WANT_READ`. OpenSSL never
  decrypts anything fake.
- Fallback (miss, error, timeout): unsplice and push the original query through
  `SSL_write`. The stack only moves ciphertext to the socket when it next
  writes, so the agent sends the produced ciphertext on `s` itself.

## Scope

Any OpenSSL user with memory BIOs. Stacks that do not use OpenSSL at all (Go
`crypto/tls`, Java JSSE, rustls) are out of reach of the SSL hooks either way.
